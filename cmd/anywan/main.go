package main

import (
	"anywan/internal/app"
	"bufio"
	"context"
	_ "embed"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"os/signal"
	"strings"
	"syscall"
)

//go:embed THIRD_PARTY.txt
var notices string

func report(state, activeExit, msg string) {
	m := map[string]string{"state": state, "message": msg}
	if activeExit != "" {
		m["active_exit"] = activeExit
	}
	json.NewEncoder(os.Stdout).Encode(m)
}
func reportStats(downBps, upBps, downTotal, upTotal uint64) {
	json.NewEncoder(os.Stdout).Encode(map[string]any{
		"state":      "stats",
		"down_bps":   downBps,
		"up_bps":     upBps,
		"down_total": downTotal,
		"up_total":   upTotal,
	})
}
func run(ctx context.Context, cancel func(), args []string) error {
	if len(args) == 0 {
		return errors.New("usage: anywan gateway [-config file] | node [-config file] | admin status|pair|switch|revoke")
	}
	cfg := ""
	if len(args) == 3 && args[1] == "-config" {
		cfg = args[2]
	} else if len(args) > 1 && args[0] != "admin" {
		return errors.New("invalid arguments")
	}
	switch args[0] {
	case "licenses":
		fmt.Print(notices)
		return nil
	case "gateway":
		if cfg == "" {
			cfg = "/etc/anywan/config.json"
		}
		return app.RunGateway(ctx, cfg)
	case "admin":
		if len(args) != 2 {
			return errors.New("expected admin action")
		}
		if e := app.Admin(args[1], os.Stdin, os.Stdout); e != nil {
			return json.NewEncoder(os.Stdout).Encode(map[string]string{"error": "AnyWAN 服务未就绪：" + e.Error()})
		}
		return nil
	case "node":
		var b []byte
		var e error
		var cmds chan string
		if cfg != "" {
			b, e = os.ReadFile(cfg)
		} else {
			r := bufio.NewReaderSize(os.Stdin, 8192)
			b, e = r.ReadSlice('\n')
			b = append([]byte{}, b...)
			cmds = make(chan string, 4)
			go func() {
				defer close(cmds)
				for {
					line, err := r.ReadString('\n')
					cmd := strings.TrimSpace(line)
					switch cmd {
					case "use":
						select {
						case cmds <- "self":
						default:
						}
					case "wan":
						select {
						case cmds <- "wan":
						default:
						}
					}
					if err != nil {
						cancel()
						return
					}
				}
			}()
		}
		if e != nil {
			return e
		}
		var n app.NodeConfig
		if e = json.Unmarshal(b, &n); e != nil {
			return errors.New("无效节点配置")
		}
		return app.RunNode(ctx, n, cmds, report, reportStats)
	}
	return errors.New("unknown mode")
}
func main() {
	ctx, cancel := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM, syscall.SIGHUP)
	defer cancel()
	if err := run(ctx, cancel, os.Args[1:]); err != nil {
		if len(os.Args) > 1 && os.Args[1] == "node" {
			report("error", "", err.Error())
		} else {
			fmt.Fprintln(os.Stderr, err)
		}
		os.Exit(1)
	}
}
