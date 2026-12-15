package main

import (
	"context"
	"flag"
	"log"
	"net/http"
	"os/signal"
	"syscall"
	"time"

	"github.com/ltzmaxwell/gnosight/server/internal/api"
	"github.com/ltzmaxwell/gnosight/server/internal/store"
)

func main() {
	addr := flag.String("addr", ":8888", "HTTP listen address")
	chainID := flag.String("chain-id", "gnoland-1", "Gno chain ID")
	gnoproveDir := flag.String("gnoprove-dir", "", "Optional local gnoprove checkout for live golden certs")
	gnocastDir := flag.String("gnocast-dir", "", "Optional local gnocast checkout for live package X-Ray")
	staticDir := flag.String("static", "", "Optional directory of built web/dist assets")
	flag.Parse()

	st := store.New(*chainID, *gnoproveDir, *gnocastDir)
	srv := &http.Server{
		Addr:              *addr,
		Handler:           api.NewServer(st, *staticDir),
		ReadHeaderTimeout: 10 * time.Second,
	}

	ctx, stop := signal.NotifyContext(context.Background(), syscall.SIGINT, syscall.SIGTERM)
	defer stop()
	go func() {
		<-ctx.Done()
		shutCtx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
		defer cancel()
		_ = srv.Shutdown(shutCtx)
	}()

	display := *addr
	if display != "" && display[0] == ':' {
		display = "127.0.0.1" + display
	}
	h := st.Health()
	log.Printf("[gnosight] listening on http://%s (packages=%d, certs=%d, revoked=%d, bounty_tvl=%d ugnot)",
		display, h.PackageCount, h.ActiveCerts, h.RevokedCerts, h.TotalBountyLock)
	if err := srv.ListenAndServe(); err != nil && err != http.ErrServerClosed {
		log.Fatalf("listen: %v", err)
	}
}
