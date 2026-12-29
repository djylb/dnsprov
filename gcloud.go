package dnsprov

import (
	"context"
	"crypto"
	"crypto/rsa"
	"crypto/sha256"
	"crypto/x509"
	"encoding/base64"
	"encoding/json"
	"encoding/pem"
	"math"
	"net/http"
	"net/url"

	"time"
)

func init() {
	register(Method{
		Name:  "gcloud",
		Title: Text{"en": "Google Cloud DNS"},
		Ways: []Way{{
			Name: "service_account", Title: Text{"en": "Service account", "zh-CN": "服务账号"},
			URL: "https://console.cloud.google.com/iam-admin/serviceaccounts",
			Params: []Param{
				{Name: "key", Kind: KindLines, Secret: true, Label: Text{"en": "Service account key", "zh-CN": "服务账号密钥"}, Hint: Text{"en": "The whole JSON file", "zh-CN": "整个 JSON 文件的内容"}},
				{Name: "project_id", Kind: KindText, Optional: true, Pattern: "[a-z0-9.:-]+", Label: Text{"en": "Project ID", "zh-CN": "项目 ID"}, Hint: Text{"en": "Only if the zones are in another project", "zh-CN": "仅当区域在另一个项目中时填写"}},
			},
			rights: []right{
				{"dns.managedZones.list", []act{actList}}, {"dns.resourceRecordSets.list", []act{actRead}}, {"dns.changes.create", []act{actWrite}},
				{"dns.resourceRecordSets.create", []act{actWrite}}, {"dns.resourceRecordSets.delete", []act{actWrite}},
			},
		}},
		Can:  full(allTypes, 1, math.MaxInt32),
		open: func(c *client) api { return openGcloud(c) },
	})
}

// gcloud speaks the Google Cloud DNS API v1 (whole record sets).
//
// A set is deleted as it was read and created anew in one change that Google
// makes completely or not at all, so a value that somebody else adds in
// between is not lost. Sets with a routing policy are the user's.
type gcloud struct {
	*client
	key gcloudKey
}

const (
	gcloudAPI   = "https://dns.googleapis.com/dns/v1/projects/"
	gcloudLogin = "https://oauth2.googleapis.com/token"
	// The limit of additions and of deletions in one change.
	gcloudValues = 1000
)

// gcloudKey is the file of a service account. Its token_uri is not used:
// signatures go to Google only.
type gcloudKey struct {
	Email   string `json:"client_email"`
	ID      string `json:"private_key_id"`
	Private string `json:"private_key"`
	Project string `json:"project_id"`
}

func openGcloud(c *client) *gcloud {
	p := &gcloud{client: c}
	if err := json.Unmarshal([]byte(c.params["key"]), &p.key); err != nil {
		p.key = gcloudKey{} // sign says so
	}
	if id := c.params["project_id"]; id != "" {
		p.key.Project = id
	}
	c.conceal(p.key.Private, p.key.ID)
	return p
}

type gcloudSet struct {
	Policy json.RawMessage `json:"routingPolicy,omitempty"`
	Name   string          `json:"name"`
	Type   string          `json:"type"`
	Data   []string        `json:"rrdatas"`
	TTL    int64           `json:"ttl"`
}

type gcloudChange struct {
	Additions []*gcloudSet `json:"additions,omitempty"`
	Deletions []*gcloudSet `json:"deletions,omitempty"`
}

// assertion is the signed statement (RFC 7523) that is exchanged for an
// access token.
func (p *gcloud) assertion() (url.Values, error) {
	block, _ := pem.Decode([]byte(p.key.Private))
	if block == nil {
		return nil, p.badKey()
	}
	parsed, err := x509.ParsePKCS8PrivateKey(block.Bytes)
	if err != nil {
		return nil, p.badKey()
	}
	key, ok := parsed.(*rsa.PrivateKey)
	if !ok || p.key.Project == "" {
		return nil, p.badKey()
	}
	now := p.now().Unix()
	head, err := p.encode(map[string]string{"alg": "RS256", "typ": "JWT", "kid": p.key.ID})
	if err != nil {
		return nil, err
	}
	claims, err := p.encode(map[string]any{
		"iss": p.key.Email, "scope": "https://www.googleapis.com/auth/ndev.clouddns.readwrite", "aud": gcloudLogin,
		"iat": now, "exp": now + int64(time.Hour/time.Second),
	})
	if err != nil {
		return nil, err
	}
	text := base64.RawURLEncoding.EncodeToString(head) + "." + base64.RawURLEncoding.EncodeToString(claims)
	sum := sha256.Sum256([]byte(text))
	sig, err := rsa.SignPKCS1v15(nil, key, crypto.SHA256, sum[:])
	if err != nil {
		return nil, p.badKey()
	}
	return url.Values{"grant_type": {"urn:ietf:params:oauth:grant-type:jwt-bearer"}, "assertion": {text + "." + base64.RawURLEncoding.EncodeToString(sig)}}, nil
}

func (p *gcloud) badKey() *Error {
	return p.fail(&Error{Kind: KindAuth, Message: "this is not the JSON file of a service account key"})
}

func (p *gcloud) call(ctx context.Context, method, path string, in, out any) error {
	token, err := p.bearer(ctx, gcloudLogin, p.assertion)
	if err != nil {
		return err
	}
	a, err := p.json(ctx, method, gcloudAPI+url.PathEscape(p.key.Project)+"/managedZones"+path, http.Header{"Authorization": {"Bearer " + token}}, in, out)
	if err != nil || a.status < 300 {
		return err
	}
	return p.unauthorized(a)
}

type gcloudZones struct {
	Next  string `json:"nextPageToken"`
	Zones []struct {
		ID         string `json:"name"`
		Name       string `json:"dnsName"`
		Visibility string `json:"visibility"`
	} `json:"managedZones"`
}

func (p *gcloud) zones(ctx context.Context) ([]string, error) {
	var out []string
	q := url.Values{}
	for {
		var body gcloudZones
		if err := p.call(ctx, http.MethodGet, "?"+q.Encode(), nil, &body); err != nil {
			return nil, err
		}
		for _, z := range body.Zones {
			if z.Visibility != "private" {
				out = append(out, z.Name)
			}
		}
		if body.Next == "" {
			return out, nil
		}
		q.Set("pageToken", body.Next)
	}
}

// zonePath finds the public zone; private ones may have the same name.
func (p *gcloud) zonePath(ctx context.Context, zone string) (string, error) {
	var body gcloudZones
	if err := p.call(ctx, http.MethodGet, "?"+url.Values{"dnsName": {zone + "."}}.Encode(), nil, &body); err != nil {
		return "", lacking(err, "dns.managedZones.list")
	}
	var path string
	for _, z := range body.Zones {
		if canonZone(z.Name) != zone || z.Visibility == "private" {
			continue
		}
		if path != "" {
			return "", p.fail(&Error{Kind: KindZone, Message: "there are several public zones " + zone})
		}
		path = "/" + url.PathEscape(z.ID)
	}
	if path == "" {
		return "", p.noZone(zone)
	}
	return path, nil
}

// mayWrite deletes a record that is not there.
func (p *gcloud) mayWrite(ctx context.Context, zone string) error {
	path, err := p.zonePath(ctx, zone)
	if err != nil {
		return err
	}
	none := &gcloudSet{Name: "_dnsprov." + zone + ".", Type: "TXT", TTL: 1, Data: []string{`"none"`}}
	return asked(p.call(ctx, http.MethodPost, path+"/changes", gcloudChange{Deletions: []*gcloudSet{none}}, nil))
}

func (p *gcloud) list(ctx context.Context, zone, name string) ([]entry, error) {
	path, err := p.zonePath(ctx, zone)
	if err != nil {
		return nil, err
	}
	q := url.Values{}
	if name != "" {
		q.Set("name", absName(name, zone)+".")
	}
	var out []entry
	for {
		var body struct {
			Next string       `json:"nextPageToken"`
			Sets []*gcloudSet `json:"rrsets"`
		}
		if err := p.call(ctx, http.MethodGet, path+"/rrsets?"+q.Encode(), nil, &body); err != nil {
			return nil, err
		}
		for _, s := range body.Sets {
			if s.Policy != nil {
				out = append(out, entry{rr: Record{Name: s.Name, Type: s.Type, TTL: time.Duration(s.TTL) * time.Second, Data: string(s.Policy), ReadOnly: true}, altered: true})
				continue
			}
			for _, v := range s.Data {
				rr := Record{Name: s.Name, Type: s.Type, Data: v, TTL: time.Duration(s.TTL) * time.Second}
				if s.Type == "TXT" {
					rr.Data = unquote(v)
				}
				out = append(out, entry{rr: rr, raw: s})
			}
		}
		if body.Next == "" {
			return out, nil
		}
		q.Set("pageToken", body.Next)
	}
}

func (p *gcloud) apply(ctx context.Context, zone string, changes []change) error {
	path, err := p.zonePath(ctx, zone)
	if err != nil {
		return err
	}
	path += "/changes"
	var batch gcloudChange
	adds, dels := 0, 0
	for _, c := range changes {
		if (adds+len(c.want) > gcloudValues || dels+len(c.have) > gcloudValues) && adds+dels > 0 {
			if err := p.call(ctx, http.MethodPost, path, batch, nil); err != nil {
				return err
			}
			batch, adds, dels = gcloudChange{}, 0, 0
		}
		if len(c.have) > 0 {
			old, _ := c.have[0].raw.(*gcloudSet)
			batch.Deletions = append(batch.Deletions, old)
		}
		if len(c.want) > 0 {
			set := &gcloudSet{Name: absName(c.name, zone) + ".", Type: c.typ, TTL: seconds(c.want[0].rr)}
			for _, e := range c.want {
				v := e.rr.Data
				if c.typ == "TXT" {
					v = quote(v)
				}
				set.Data = append(set.Data, v)
			}
			batch.Additions = append(batch.Additions, set)
		}
		adds, dels = adds+len(c.want), dels+len(c.have)
	}
	return p.call(ctx, http.MethodPost, path, batch, nil)
}
