// A busy Go program for tests/guest_recursion.rs (bn-1jih), from the Mythos review of bn-sfo4: a
// netlink route dump, DNS over UDP with Go's own resolver, HTTP, and concurrent TCP and UDP sends by
// 8 goroutines. Go's runtime adds its own threads, futexes, nanosleeps and preemption signals. The
// staging script builds it with CGO_ENABLED=0.
//
// Usage: busy HOST TCP-PORT UDP-PORT [SCALE]: HOST is the address of the test's servers, which its DNS
// server also gives for name.test; SCALE (default 1) multiplies the sends of each goroutine.
package main

import (
	"context"
	"fmt"
	"io"
	"net"
	"net/http"
	"os"
	"strconv"
	"sync"
	"time"
)

func main() {
	host, port, uport := os.Args[1], os.Args[2], os.Args[3]
	scale := 1
	if len(os.Args) > 4 {
		if n, err := strconv.Atoi(os.Args[4]); err == nil && n > 0 {
			scale = n
		}
	}
	ifs, err := net.Interfaces()
	fmt.Println("interfaces", len(ifs), err)
	addrs, err := net.InterfaceAddrs()
	fmt.Println("addrs", addrs, err)
	r := &net.Resolver{PreferGo: true}
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	hs, err := r.LookupHost(ctx, "name.test")
	fmt.Println("lookup", hs, err)
	resp, err := http.Get("http://name.test:" + port + "/")
	if err == nil {
		b, _ := io.ReadAll(resp.Body)
		resp.Body.Close()
		fmt.Println("http", resp.StatusCode, string(b))
	} else {
		fmt.Println("http err", err)
	}
	var wg sync.WaitGroup
	var mu sync.Mutex
	sent := 0
	for i := 0; i < 8; i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			n := 0
			if u, err := net.Dial("udp", host+":"+uport); err == nil {
				for j := 0; j < 500*scale; j++ {
					if _, err := u.Write(make([]byte, 100)); err == nil {
						n++
					}
				}
				u.Close()
			}
			if c, err := net.Dial("tcp", host+":"+port); err == nil {
				for j := 0; j < 200*scale; j++ {
					if _, err := c.Write([]byte("sink sink sink sink ")); err == nil {
						n++
					}
				}
				c.Close()
			}
			mu.Lock()
			sent += n
			mu.Unlock()
		}()
	}
	wg.Wait()
	fmt.Println("concurrent sends", sent)
	pc, err := net.ListenPacket("udp", host+":0")
	if err == nil {
		ua, _ := net.ResolveUDPAddr("udp", host+":"+uport)
		n, err := pc.WriteTo(make([]byte, 100), ua)
		fmt.Println("writeto", n, err)
	}
	fmt.Println("go ok")
}
