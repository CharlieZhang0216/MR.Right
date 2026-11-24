// Mr.Right 控制面入口: 单二进制 = HTTP API + 内嵌前端 + planner 编排 + 沙箱调度。
package main

import (
	"context"
	"crypto/rand"
	"encoding/hex"
	"flag"
	"log"
	"net/http"
	"os"
	"os/signal"
	"syscall"
	"time"

	"github.com/charliezhang0216/mr.right/internal/version"
	"github.com/charliezhang0216/mr.right/server"
)

func main() {
	addr := flag.String("addr", ":8790", "HTTP listen address")
	dsn := flag.String("dsn", os.Getenv("MRRIGHT_PG_DSN"), "postgres DSN (or env MRRIGHT_PG_DSN)")
	dataDir := flag.String("data", "data", "data dir (jwt key etc)")
	flag.Parse()

	if *dsn == "" {
		*dsn = "postgres://mrright:mrright-dev@127.0.0.1:5434/mrright?sslmode=disable"
	}

	// 内部 API token: 优先用环境变量(dev.sh 统一生成, 与 egress 共享); 否则随机生成。
	internalToken := os.Getenv("MRRIGHT_INTERNAL_TOKEN")
	if internalToken == "" {
		itok := make([]byte, 24)
		if _, err := rand.Read(itok); err != nil {
			log.Fatal(err)
		}
		internalToken = hex.EncodeToString(itok)
	}

	srv, err := server.New(server.Config{
		Addr:          *addr,
		DSN:           *dsn,
		DataDir:       *dataDir,
		InternalToken: internalToken,
		EgressToken:   os.Getenv("MRRIGHT_EGRESS_TOKEN"),
	})
	if err != nil {
		log.Fatalf("init: %v", err)
	}

	hs := &http.Server{Addr: *addr, Handler: srv.Routes(), ReadHeaderTimeout: 10 * time.Second}

	ctx, stop := signal.NotifyContext(context.Background(), syscall.SIGINT, syscall.SIGTERM)
	defer stop()

	go func() {
		log.Printf("Mr.Right %s control plane listening on %s", version.String(), *addr)
		if err := hs.ListenAndServe(); err != nil && err != http.ErrServerClosed {
			log.Fatal(err)
		}
	}()

	<-ctx.Done()
	log.Println("shutting down...")
	shutCtx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	_ = hs.Shutdown(shutCtx)
	srv.Close()
}
