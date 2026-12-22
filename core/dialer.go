package core

import (
	"bufio"
	"context"
	"encoding/base64"
	"errors"
	"fmt"
	"net"
	"net/http"
	"net/url"
	"time"

	"golang.org/x/net/proxy"
)

type dialFunc func(addr string) (net.Conn, error)

// Keepalives only have to notice servers that vanished. Probing often would keep waking the radio for
// every idle connection of every app.
var netDialer = &net.Dialer{
	Timeout:         10 * time.Second,
	KeepAliveConfig: net.KeepAliveConfig{Enable: true, Idle: 10 * time.Minute, Interval: 30 * time.Second, Count: 4},
}

func directDial(addr string) (net.Conn, error) { return netDialer.Dial("tcp", addr) }

func newDialer(raw string) (dialFunc, error) {
	if raw == "" {
		return nil, errors.New("no address set")
	}
	u, err := url.Parse(raw)
	if err != nil {
		return nil, errors.New("not a valid address, want socks5://host:port") // err would quote the password
	}
	if u.Port() == "" {
		return nil, errors.New("address needs a port, like socks5://host:port")
	}
	switch u.Scheme {
	case "socks5", "socks5h":
		var auth *proxy.Auth
		if u.User != nil {
			p, _ := u.User.Password()
			auth = &proxy.Auth{User: u.User.Username(), Password: p}
		}
		d, err := proxy.SOCKS5("tcp", u.Host, auth, nil)
		if err != nil {
			return nil, err
		}
		// DialContext wraps the socket and hides CloseWrite.
		socks, ok := d.(interface {
			DialWithConn(context.Context, net.Conn, string, string) (net.Addr, error)
		})
		if !ok {
			return nil, fmt.Errorf("proxy: SOCKS5 dialer lacks DialWithConn")
		}
		return func(a string) (net.Conn, error) {
			ctx, cancel := context.WithTimeout(context.Background(), netDialer.Timeout)
			defer cancel()
			c, err := netDialer.DialContext(ctx, "tcp", u.Host)
			if err != nil {
				return nil, err
			}
			if _, err = socks.DialWithConn(ctx, c, "tcp", a); err != nil {
				c.Close()
				return nil, err
			}
			return c, nil
		}, nil
	case "http":
		return func(a string) (net.Conn, error) { return httpConnect(u, a) }, nil
	}
	return nil, fmt.Errorf("unsupported type %q, want socks5 or http", u.Scheme)
}

func httpConnect(u *url.URL, addr string) (net.Conn, error) {
	c, err := netDialer.Dial("tcp", u.Host)
	if err != nil {
		return nil, err
	}
	req := &http.Request{Method: "CONNECT", URL: &url.URL{Opaque: addr}, Host: addr, Header: http.Header{}}
	if u.User != nil {
		p, _ := u.User.Password()
		req.Header.Set("Proxy-Authorization", "Basic "+base64.StdEncoding.EncodeToString([]byte(u.User.Username()+":"+p)))
	}
	c.SetDeadline(time.Now().Add(10 * time.Second))
	if err := req.Write(c); err != nil {
		c.Close()
		return nil, err
	}
	br := bufio.NewReader(c)
	resp, err := http.ReadResponse(br, req)
	if err != nil {
		c.Close()
		return nil, err
	}
	if resp.StatusCode != 200 {
		c.Close()
		return nil, fmt.Errorf("proxy CONNECT %s: %s", addr, resp.Status)
	}
	c.SetDeadline(time.Time{})
	return proxyStream(c, br)
}

func proxyStream(c net.Conn, br *bufio.Reader) (net.Conn, error) {
	if br.Buffered() > 0 { // server spoke first through the tunnel; don't lose those bytes
		tcp, ok := c.(halfCloseConn)
		if !ok {
			c.Close()
			return nil, fmt.Errorf("proxy CONNECT: unexpected socket %T", c)
		}
		return &bufConn{tcp, br}, nil
	}
	return c, nil
}

type halfCloseConn interface {
	net.Conn
	CloseWrite() error
}

type bufConn struct {
	halfCloseConn
	r *bufio.Reader
}

func (b *bufConn) Read(p []byte) (int, error) { return b.r.Read(p) }

func (b *bufConn) SetLinger(sec int) error {
	if l, ok := b.halfCloseConn.(interface{ SetLinger(int) error }); ok {
		return l.SetLinger(sec)
	}
	return nil
}
