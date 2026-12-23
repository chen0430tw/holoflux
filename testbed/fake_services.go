package testbed

import (
	"fmt"
	"net"
	"net/http"
	"sync"
)

// FakeServices spins up decoy TCP listeners so recon plugins have something to find.
// Inspired by D:\cygport\metasploit-cygwin-porting.md fake_target.py.
type FakeServices struct {
	listeners []net.Listener
	httpSrv   *http.Server
	mu        sync.Mutex
}

func NewFakeServices() *FakeServices {
	return &FakeServices{}
}

// StartAll opens listeners. Returns the ports they bound to.
func (fs *FakeServices) StartAll() (ports []int, err error) {
	// 1. Fake FTP (banner only)
	p, err := fs.startBanner("FTP", "220 vsftpd 3.0.5 (HoloFlux testbed)\r\n")
	if err != nil {
		return nil, err
	}
	ports = append(ports, p)

	// 2. Fake SSH (banner only)
	p, err = fs.startBanner("SSH", "SSH-2.0-OpenSSH_9.2p1 Debian-2\r\n")
	if err != nil {
		return nil, err
	}
	ports = append(ports, p)

	// 3. Fake SMTP (banner only)
	p, err = fs.startBanner("SMTP", "220 mail.testbed.local ESMTP Postfix\r\n")
	if err != nil {
		return nil, err
	}
	ports = append(ports, p)

	// 4. Fake HTTP (real handler)
	mux := http.NewServeMux()
	mux.HandleFunc("/", func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Server", "Apache/2.4.57 (HoloFlux testbed)")
		fmt.Fprint(w, "<html><body><h1>Testbed</h1></body></html>")
	})
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		return nil, err
	}
	fs.mu.Lock()
	fs.listeners = append(fs.listeners, ln)
	fs.mu.Unlock()

	fs.httpSrv = &http.Server{Handler: mux}
	go fs.httpSrv.Serve(ln)
	ports = append(ports, ln.Addr().(*net.TCPAddr).Port)

	return ports, nil
}

// startBanner creates a TCP listener that sends a banner to each connection then closes it.
func (fs *FakeServices) startBanner(name, banner string) (int, error) {
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		return 0, fmt.Errorf("fake %s: %w", name, err)
	}

	fs.mu.Lock()
	fs.listeners = append(fs.listeners, ln)
	fs.mu.Unlock()

	go func() {
		for {
			conn, err := ln.Accept()
			if err != nil {
				return // listener closed
			}
			go func(c net.Conn) {
				defer c.Close()
				c.Write([]byte(banner))
				// read one byte to detect client disconnect, then close
				buf := make([]byte, 1)
				c.Read(buf)
			}(conn)
		}
	}()

	return ln.Addr().(*net.TCPAddr).Port, nil
}

func (fs *FakeServices) StopAll() {
	fs.mu.Lock()
	defer fs.mu.Unlock()

	if fs.httpSrv != nil {
		fs.httpSrv.Close()
	}
	for _, ln := range fs.listeners {
		ln.Close()
	}
	fs.listeners = nil
}
