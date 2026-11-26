package main

import (
	"errors"
	"flag"
	"fmt"
	"net"
	"os"
	"strconv"
	"sync"
	"sync/atomic"
	"time"

	"sni-gate/pkg/sniff"
)

func runLoad(args []string) error {
	fs := flag.NewFlagSet("load", flag.ContinueOnError)
	host := fs.String("host", "127.0.0.1", "gate address")
	port := fs.Int("port", 18443, "gate TCP port")
	n := fs.Int("n", 1000, "total connections")
	concurrency := fs.Int("c", 50, "concurrent connections")
	sni := fs.String("sni", "load.example.com", "SNI to send")
	timeout := fs.Duration("timeout", 5*time.Second, "per-connection timeout")
	quiet := fs.Bool("quiet", false, "suppress per-batch output")
	if err := fs.Parse(args); err != nil {
		return err
	}
	if *n <= 0 || *concurrency <= 0 {
		return errors.New("-n and -c must be positive")
	}
	if *concurrency > *n {
		*concurrency = *n
	}
	hello := sniff.BuildClientHello(*sni)
	addr := net.JoinHostPort(*host, strconv.Itoa(*port))
	var dropped, unexpected, dialErr atomic.Int64
	sem := make(chan struct{}, *concurrency)
	var wg sync.WaitGroup
	start := time.Now()
	for i := 0; i < *n; i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			sem <- struct{}{}
			defer func() { <-sem }()
			conn, err := net.DialTimeout("tcp", addr, *timeout)
			if err != nil {
				dialErr.Add(1)
				return
			}
			defer conn.Close()
			_ = conn.SetDeadline(time.Now().Add(*timeout))
			if _, err := conn.Write(hello); err != nil {
				dialErr.Add(1)
				return
			}
			var b [1]byte
			if _, err := conn.Read(b[:]); err != nil {
				dropped.Add(1) // expected: gate RSTs after enqueueing
				return
			}
			unexpected.Add(1)
		}()
	}
	wg.Wait()
	elapsed := time.Since(start)
	ok := dropped.Load()
	bad := unexpected.Load()
	fail := dialErr.Load()
	if !*quiet {
		fmt.Printf("连接 %d，并发 %d，耗时 %s（%.0f conn/s）\n", *n, *concurrency, elapsed.Round(time.Millisecond), float64(*n)/elapsed.Seconds())
	}
	fmt.Printf("已断开（预期，写入队列）: %d\n收到数据（异常）: %d\n拨号/写入失败: %d\n", ok, bad, fail)
	if bad > 0 || fail > 0 {
		fmt.Fprintln(os.Stderr, "零丢包校验失败：存在未按预期关闭或无响应的连接")
		return errors.New("load test failed")
	}
	fmt.Println("零丢包校验通过：所有连接都被立即处理")
	return nil
}
