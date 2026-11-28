package main

import (
	"context"
	"flag"
	"fmt"
	"log"
	"net"
	"net/http"
	"os"
	"os/signal"
	"strconv"
	"strings"
	"syscall"

	"github.com/PeronGH/wisp2socks/internal/proxy"
	"github.com/PeronGH/wisp2socks/wisp"
)

type headerFlags http.Header

func (h headerFlags) String() string { return "" }

func (h headerFlags) Set(val string) error {
	k, v, ok := strings.Cut(val, ":")
	if !ok || strings.TrimSpace(k) == "" {
		return fmt.Errorf("invalid header %q, expected 'Name: Value'", val)
	}
	http.Header(h).Add(strings.TrimSpace(k), strings.TrimSpace(v))
	return nil
}

func main() {
	listenAddr := flag.String("l", "127.0.0.1:1080", "listen address (host:port or port)")
	headers := make(headerFlags)
	flag.Var(headers, "H", "HTTP header for WebSocket upgrade, repeatable")

	flag.Usage = func() {
		fmt.Fprintf(os.Stderr, "Usage: %s [-l host:port|port] [-H 'Name: Value'] <wisp-url>\n\n", os.Args[0])
		flag.PrintDefaults()
	}
	flag.Parse()

	if flag.NArg() != 1 {
		flag.Usage()
		os.Exit(2)
	}
	serverURL := flag.Arg(0)

	listen := *listenAddr
	if _, err := strconv.ParseUint(listen, 10, 16); err == nil {
		listen = "127.0.0.1:" + listen
	}

	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer stop()

	var opts *wisp.DialOptions
	if len(headers) > 0 {
		opts = &wisp.DialOptions{HTTPHeader: http.Header(headers)}
	}

	srv := proxy.NewServer(serverURL, opts)
	defer srv.Close()

	if _, err := srv.Connect(ctx); err != nil {
		log.Fatalf("connect %s: %v", serverURL, err)
	}

	ln, err := net.Listen("tcp", listen)
	if err != nil {
		log.Fatalf("listen %s: %v", listen, err)
	}
	defer ln.Close()

	go func() {
		<-ctx.Done()
		_ = ln.Close()
	}()

	log.Printf("listening on %s -> %s", ln.Addr(), serverURL)
	if err := srv.Serve(ctx, ln); err != nil {
		log.Fatalf("serve: %v", err)
	}
}
