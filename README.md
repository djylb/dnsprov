# dnsprov

**Change DNS records at 22 providers through one interface, and let your users
pick theirs from a list.**

Use it when your program

- gets certificates by DNS-01 and must set a TXT record wherever the user's
  domain happens to be;
- keeps a name pointed at a changing address;
- has a settings page where the user chooses a DNS provider and enters the
  credentials. Each provider describes its own fields, so you write the form
  once.

It is not a tool for managing whole zones: it creates no zones, and it leaves
records with routing policies alone. If you only ever use one provider, its own
API is just as good. It does not answer DNS queries.

What it does that a direct API call does not:

- **Keeps what is not yours.** Adding or deleting one value leaves the other
  values at that name in place, also when a call fails halfway.
- **Writes new values before old ones go**, so that an interrupted change
  leaves the name answered.
- **Describes every provider as data.** `Methods()` encodes to JSON: titles and
  labels in English and Chinese, ways to sign in, patterns, record types, TTL
  limits.
- **Says what is wrong.** An error is one of six kinds, for example a missing
  permission with the name the provider's page gives it, or a rate limit with
  the time to wait.
- **Checks credentials without a change.** `Inspect` tells which zones they
  reach and what they may do.
- **Uses only the standard library.** No provider SDK.

```sh
go get github.com/djylb/dnsprov
```

Requires Go 1.27.

## Example

```go
var errProvider = errors.New("unknown provider")

func publish(ctx context.Context, provider string, params map[string]string, token string) error {
	method, ok := dnsprov.Find(provider) // a name from Methods(), chosen by the user
	if !ok {
		return fmt.Errorf("%w: %s", errProvider, provider)
	}
	records, err := method.Open(dnsprov.Config{Params: params})
	if err != nil {
		return fmt.Errorf("open provider: %w", err) // a *ParamError names the parameter
	}
	_, err = records.SetRecords(ctx, "example.org", []dnsprov.Record{
		{Name: "_acme-challenge", Type: "TXT", Data: token, TTL: time.Minute},
	})
	if err != nil {
		return fmt.Errorf("publish token: %w", err)
	}
	return nil
}
```

`SetRecords` replaces the values of a name and type. `AppendRecords` and
`DeleteRecords` touch single values.

## Providers

| Name | Provider | Name | Provider |
| --- | --- | --- | --- |
| `alidns` | Alibaba Cloud DNS | `ionos` | IONOS |
| `azure` | Azure DNS | `linode` | Linode (Akamai) |
| `cloudflare` | Cloudflare | `namedotcom` | Name.com |
| `cloudns` | ClouDNS | `namesilo` | NameSilo |
| `digitalocean` | DigitalOcean | `netcup` | netcup CloudDNS |
| `dynv6` | dynv6 | `ovh` | OVHcloud |
| `gandi` | Gandi | `route53` | Amazon Route 53 |
| `gcloud` | Google Cloud DNS | `spaceship` | Spaceship |
| `godaddy` | GoDaddy | `tencentcloud` | DNSPod (Tencent Cloud) |
| `hetzner` | Hetzner | `volcengine` | Volcengine DNS |
| `huaweicloud` | Huawei Cloud DNS | `vultr` | Vultr |

These names and the names of parameters never change, so you can store them.

## Good to know

- Open one executor per credential and keep it. It remembers a rate limit and
  makes no request until the time is over.
- Calls are not repeated for you. `Error.Kind` tells whether trying again can
  help.
- A TTL outside the provider's limits is moved to the nearest one. The returned
  records have the TTL that was written.
- Give zones and names in ASCII (`xn--…` for international names).
- A record behind the provider's proxy answers with other addresses.
  `Record.AsWritten` tells whether a DNS query can confirm the value.

See the [API reference](https://pkg.go.dev/github.com/djylb/dnsprov) for the
rest.

## License

[Apache-2.0](LICENSE).
