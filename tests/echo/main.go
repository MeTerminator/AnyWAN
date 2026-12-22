// Test endpoint and transport checks for the disconnected VM.
package main

import (
	"bufio"
	"bytes"
	"fmt"
	"io"
	"log"
	"net"
	"net/http"
	"os"
	"time"
)

const endpoint = "203.0.113.6:8080"

func must(e error) {
	if e != nil {
		log.Fatal(e)
	}
}
func main() {
	if os.Getenv("ANYWAN_VM") != "isolated" {
		return
	}
	if len(os.Args) > 1 {
		switch os.Args[1] {
		case "udp":
			u, e := net.DialTimeout("udp4", endpoint, 4*time.Second)
			must(e)
			defer u.Close()
			u.SetDeadline(time.Now().Add(4 * time.Second))
			_, e = u.Write([]byte("echo"))
			must(e)
			b := make([]byte, 64)
			n, e := u.Read(b)
			must(e)
			fmt.Print(string(b[:n]))
		case "upload", "fail":
			c, e := net.DialTimeout("tcp4", "192.168.1.1:1080", 4*time.Second)
			must(e)
			defer c.Close()
			c.SetDeadline(time.Now().Add(16 * time.Second))
			fmt.Fprintf(c, "CONNECT %s HTTP/1.1\r\nHost: %s\r\n\r\n", endpoint, endpoint)
			r := bufio.NewReader(c)
			resp, e := http.ReadResponse(r, &http.Request{Method: "CONNECT"})
			must(e)
			if os.Args[1] == "fail" {
				fmt.Print(resp.StatusCode)
				return
			}
			if resp.StatusCode != 200 {
				log.Fatal(resp.Status)
			}
			// Exercise the tunnel with plain HTTP in the memory-only lab. Production
			// WebDAV clients would negotiate their own TLS inside the same byte stream.
			req, e := http.NewRequest("PUT", "http://"+endpoint+"/data", bytes.NewReader(bytes.Repeat([]byte("a"), 1<<20)))
			must(e)
			must(req.Write(c))
			reply, e := http.ReadResponse(r, req)
			must(e)
			b, e := io.ReadAll(reply.Body)
			must(e)
			fmt.Print(string(b))
		}
		return
	}
	u, e := net.ListenPacket("udp4", endpoint)
	must(e)
	go func() {
		b := make([]byte, 1500)
		for {
			_, a, err := u.ReadFrom(b)
			if err != nil {
				return
			}
			host, _, _ := net.SplitHostPort(a.String())
			u.WriteTo([]byte(host), a)
		}
	}()
	log.Fatal(http.ListenAndServe(endpoint, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		host, _, _ := net.SplitHostPort(r.RemoteAddr)
		if r.Method == "PUT" {
			n, err := io.Copy(io.Discard, r.Body)
			if err != nil {
				http.Error(w, "upload failed", 500)
				return
			}
			fmt.Fprintf(w, "%s/%d", host, n)
			return
		}
		fmt.Fprintln(w, host)
	})))
}
