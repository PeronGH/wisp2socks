package main

import (
	"context"
	"flag"
	"fmt"
	"log/slog"
	"net"
	"net/http"
	"os"
	"os/signal"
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
	listenAddr := flag.String("listen", "127.0.0.1:1080", "listen address (host:port) for HTTP/SOCKS proxy")
	wispURL := flag.String("wisp", "", "Wisp v1 server WebSocket URL (e.g. wss://example.com/wisp/)")
	verbose := flag.Bool("v", false, "enable debug logging")
	headers := make(headerFlags)
	flag.Var(headers, "H", "custom HTTP header for WebSocket upgrade, repeatable (e.g. 'Origin: https://example.com')")

	flag.Usage = func() {
		fmt.Fprintf(os.Stderr, "Usage: %s [flags] [wisp-url]\n", os.Args[0])
		fmt.Fprintf(os.Stderr, "       %s <listen-host:port> <wisp-url>\n\n", os.Args[0])
		flag.PrintDefaults()
	}
	flag.Parse()

	listen := *listenAddr
	serverURL := *wispURL
	if serverURL == "" {
		switch flag.NArg() {
		case 1:
			serverURL = flag.Arg(0)
		case 2:
			listen = flag.Arg(0)
			serverURL = flag.Arg(1)
		}
	}
	if serverURL == "" {
		flag.Usage()
		os.Exit(2)
	}

	level := slog.LevelInfo
	if *verbose {
		level = slog.LevelDebug
	}
	logger := slog.New(slog.NewTextHandler(os.Stderr, &slog.HandlerOptions{Level: level}))

	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer stop()

	var dialOpts *wisp.DialOptions
	if len(headers) > 0 {
		dialOpts = &wisp.DialOptions{HTTPHeader: http.Header(headers)}
	}
	dialer := proxy.NewReconnectDialer(serverURL, dialOpts, logger)
	defer dialer.Close()

	client, err := dialer.Connect(ctx)
	if err != nil {
		logger.Error("failed to connect to wisp server", "url", serverURL, "err", err)
		os.Exit(1)
	}
	logger.Info("connected to wisp server", "url", serverURL, "initial_buffer", client.InitialBufferSize())

	ln, err := net.Listen("tcp", listen)
	if err != nil {
		logger.Error("failed to listen", "addr", listen, "err", err)
		os.Exit(1)
	}
	defer ln.Close()

	go func() {
		<-ctx.Done()
		_ = ln.Close()
	}()

	logger.Info("listening for HTTP/SOCKS4/SOCKS5 connections", "addr", ln.Addr().String())
	srv := proxy.NewServer(dialer, logger)
	if err := srv.Serve(ctx, ln); err != nil {
		logger.Error("proxy server error", "err", err)
		os.Exit(1)
	}
}
