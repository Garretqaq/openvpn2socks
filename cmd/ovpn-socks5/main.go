package main

import (
	"context"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"log/slog"
	"net"
	"net/http"
	"os"
	"os/signal"
	"sync"
	"syscall"
	"time"

	"go-openvpn-socks5/internal/config"
	"go-openvpn-socks5/internal/dialer"
	"go-openvpn-socks5/internal/httpproxy"
	"go-openvpn-socks5/internal/openvpn"
	"go-openvpn-socks5/internal/socks5"
)

func main() {
	cfg, err := config.Load(os.Args[1:])
	if err != nil {
		if errors.Is(err, flag.ErrHelp) {
			os.Exit(0)
		}
		fmt.Fprintf(os.Stderr, "configuration error: %v\n", err)
		os.Exit(2)
	}

	level, _ := config.ParseLogLevel(cfg.LogLevel)
	logger := slog.New(slog.NewTextHandler(os.Stdout, &slog.HandlerOptions{Level: level}))

	sigCtx, stop := signal.NotifyContext(context.Background(), syscall.SIGINT, syscall.SIGTERM)
	defer stop()

	runCtx, cancelRun := context.WithCancel(sigCtx)
	defer cancelRun()

	var (
		mgr            *openvpn.Manager
		statusProvider dialer.StatusProvider
		wg             sync.WaitGroup
		errCh          = make(chan error, 4)
	)

	startService := func(name string, fn func(context.Context) error) {
		wg.Add(1)
		go func() {
			defer wg.Done()
			if err := fn(runCtx); err != nil && runCtx.Err() == nil {
				errCh <- fmt.Errorf("%s: %w", name, err)
			}
		}()
	}

	if !cfg.ProxyOnly {
		mgr = openvpn.NewManager(openvpn.Options{
			Binary:     cfg.OVPNBinary,
			ConfigPath: cfg.OVPNConfig,
			AuthFile:   cfg.OVPNAuthFile,
			Username:   cfg.OVPNUser,
			Password:   cfg.OVPNPass,
			ExtraArgs:  cfg.OVPNExtraArgs,
			Logger:     logger,
		})
		statusProvider = mgr
		startService("openvpn", mgr.Start)
	} else {
		logger.Warn("starting in proxy-only mode without openvpn supervision")
	}

	vpnDialer := dialer.New(dialer.Options{
		Status:        statusProvider,
		KillSwitch:    cfg.KillSwitch,
		BindInterface: cfg.BindInterface,
		DNSServers:    cfg.DNSServers,
		AutoDNS:       cfg.AutoDNS,
		Timeout:       cfg.DialTimeout,
		Logger:        logger,
	})

	if cfg.SOCKS5Addr != "" {
		s5 := socks5.NewServer(socks5.Options{
			Addr:     cfg.SOCKS5Addr,
			Username: cfg.ProxyUser,
			Password: cfg.ProxyPass,
			Dialer:   vpnDialer,
			Logger:   logger,
		})
		startService("socks5", s5.ListenAndServe)
	}

	if cfg.HTTPAddr != "" {
		hp := httpproxy.NewServer(httpproxy.Options{
			Addr:     cfg.HTTPAddr,
			Username: cfg.ProxyUser,
			Password: cfg.ProxyPass,
			Dialer:   vpnDialer,
			Logger:   logger,
		})
		startService("httpproxy", hp.ListenAndServe)
	}

	if cfg.HealthAddr != "" {
		startService("health", func(ctx context.Context) error {
			return serveHealth(ctx, cfg.HealthAddr, cfg.ProxyOnly, mgr, logger)
		})
	}

	var exitErr error
	select {
	case <-sigCtx.Done():
		logger.Info("shutdown signal received, stopping services")
	case err := <-errCh:
		exitErr = err
		logger.Error("service failed, shutting down", "error", err)
	}

	cancelRun()
	wg.Wait()

	if exitErr != nil {
		os.Exit(1)
	}
}

type healthResponse struct {
	OK        bool            `json:"ok"`
	ProxyOnly bool            `json:"proxy_only"`
	VPN       *openvpn.Status `json:"vpn,omitempty"`
}

func serveHealth(ctx context.Context, addr string, proxyOnly bool, mgr *openvpn.Manager, logger *slog.Logger) error {
	ln, err := net.Listen("tcp", addr)
	if err != nil {
		return fmt.Errorf("listen health %s: %w", addr, err)
	}
	defer ln.Close()

	logger.Info("health endpoint listening", "addr", ln.Addr().String())

	mux := http.NewServeMux()
	mux.HandleFunc("GET /healthz", func(w http.ResponseWriter, r *http.Request) {
		resp := healthResponse{
			OK:        proxyOnly,
			ProxyOnly: proxyOnly,
		}
		if !proxyOnly && mgr != nil {
			st := mgr.Status()
			resp.VPN = &st
			resp.OK = st.IsConnected()
		}

		w.Header().Set("Content-Type", "application/json")
		if resp.OK {
			w.WriteHeader(http.StatusOK)
		} else {
			w.WriteHeader(http.StatusServiceUnavailable)
		}
		_ = json.NewEncoder(w).Encode(resp)
	})

	srv := &http.Server{
		Handler:           mux,
		ReadHeaderTimeout: 5 * time.Second,
	}

	errCh := make(chan error, 1)
	go func() {
		err := srv.Serve(ln)
		if errors.Is(err, http.ErrServerClosed) {
			err = nil
		}
		errCh <- err
	}()

	select {
	case err := <-errCh:
		return err
	case <-ctx.Done():
		shutCtx, cancel := context.WithTimeout(context.Background(), 3*time.Second)
		defer cancel()
		_ = srv.Shutdown(shutCtx)
		return <-errCh
	}
}
