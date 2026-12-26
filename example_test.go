package dnsprov_test

import (
	"context"
	"errors"
	"fmt"
	"time"

	"github.com/djylb/dnsprov"
)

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

func Example() {
	err := publish(context.Background(), "cloudflare", nil, "token")
	fmt.Println(err)
	// Output: open provider: cloudflare: parameter api_token is missing
}

func ExampleMethods() {
	for _, m := range dnsprov.Methods() {
		if m.Name != "cloudflare" {
			continue
		}
		for _, p := range m.Ways[0].Params {
			fmt.Printf("%s: %s, secret %t, optional %t\n", p.Name, p.Label["en"], p.Secret, p.Optional)
		}
	}
	// Output:
	// api_token: API token, secret true, optional false
	// zone_id: Zone ID, secret false, optional true
}
