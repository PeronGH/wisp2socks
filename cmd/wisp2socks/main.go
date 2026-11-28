package main

import (
	"context"
	"flag"
	"fmt"
	"log/slog"
	"net"
	"os"
	"os/signal"
	"syscall"

	"github.com/PeronGH/wisp2socks/internal/proxy"
)

func main() {
	listenAddr := flag.String("listen", "127.0.0.1:1080", "listen address (host:port) for HTTP/SOCKS proxy")
	wispURL := flag.String("wisp", "", "Wisp v1 server WebSocket URL (e.g. wss://example.com/wisp/)")
	verbose := flag.Bool("v", false, "enable debug logging")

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

	dialer := proxy.NewReconnectDialer(serverURL, nil, logger)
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
