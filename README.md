# wisp2socks

A Go [Wisp v1](https://github.com/MercuryWorkshop/wisp-protocol/blob/v1/protocol.md) client library and HTTP / SOCKS5 proxy CLI.

## Usage

### CLI

```sh
go run ./cmd/wisp2socks -l 1080 wss://example.com/wisp/
```

Omit `-l` to bind to an ephemeral port on `127.0.0.1`. Pass custom WebSocket upgrade headers with `-H` (repeatable):

```sh
wisp2socks -l 127.0.0.1:1080 -H "Origin: https://example.com" wss://example.com/wisp/
```

Use with `curl` as HTTP or SOCKS5:

```sh
curl -x http://127.0.0.1:1080 https://example.com
curl -x socks5h://127.0.0.1:1080 https://example.com
```

### Library

```go
client, err := wisp.Dial(ctx, "wss://example.com/wisp/", nil)
if err != nil {
	return err
}
defer client.Close()

httpClient := &http.Client{
	Transport: &http.Transport{DialContext: client.Dial},
}
resp, err := httpClient.Get("https://example.com")
```
