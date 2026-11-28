# wisp2socks

A Go implementation of the [Wisp v1](https://github.com/MercuryWorkshop/wisp-protocol/blob/v1/protocol.md) client protocol and a mixed HTTP / SOCKS4 / SOCKS5 proxy CLI backed by a Wisp v1 server.

## Usage

### CLI

Run a local HTTP + SOCKS4 + SOCKS5 (TCP and UDP) proxy on a single address:

```sh
go run ./cmd/wisp2socks -listen 127.0.0.1:1080 -wisp wss://example.com/wisp/
```

Custom WebSocket upgrade headers can be passed with `-H` (repeatable):

```sh
wisp2socks -listen 127.0.0.1:1080 -H "Origin: https://example.com" -wisp wss://example.com/wisp/
```

Positional arguments are also supported:

```sh
wisp2socks 127.0.0.1:1080 wss://example.com/wisp/
```

Use it with `curl` as either an HTTP or SOCKS5 proxy:

```sh
curl -x http://127.0.0.1:1080 https://example.com
curl -x socks5h://127.0.0.1:1080 https://example.com
```

### Library

Import `github.com/PeronGH/wisp2socks/wisp`:

```go
package main

import (
	"context"
	"fmt"
	"io"
	"net/http"

	"github.com/PeronGH/wisp2socks/wisp"
)

func main() {
	ctx := context.Background()
	client, err := wisp.Dial(ctx, "wss://example.com/wisp/", nil)
	if err != nil {
		panic(err)
	}
	defer client.Close()

	httpClient := &http.Client{
		Transport: &http.Transport{
			DialContext: client.Dial,
		},
	}
	resp, err := httpClient.Get("https://example.com")
	if err != nil {
		panic(err)
	}
	defer resp.Body.Close()

	body, _ := io.ReadAll(resp.Body)
	fmt.Println(resp.Status, len(body))
}
```
