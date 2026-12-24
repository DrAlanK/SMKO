package transport

import (
	"bytes"
	"io"
	"mime"
	"net"
	"net/http"
	"strings"
	"sync"
	"time"
)

const defaultDoHWorkers = 16

type DoHPacketConn struct {
	client    *http.Client
	urlString string
	sendQueue chan []byte
	recvQueue chan []byte
	closed    chan struct{}
	closeOnce sync.Once
	wg        sync.WaitGroup
}

func NewDoHPacketConn(rt http.RoundTripper, urlString string) *DoHPacketConn {
	c := &DoHPacketConn{
		client: &http.Client{
			Transport: rt,
			Timeout:   15 * time.Second,
		},
		urlString: urlString,
		sendQueue: make(chan []byte, 1024),
		recvQueue: make(chan []byte, 1024),
		closed:    make(chan struct{}),
	}
	for i := 0; i < defaultDoHWorkers; i++ {
		c.wg.Add(1)
		go c.worker()
	}
	return c
}

func (c *DoHPacketConn) worker() {
	defer c.wg.Done()
	for {
		select {
		case <-c.closed:
			return
		case p := <-c.sendQueue:
			c.sendHTTP(p)
		}
	}
}

func (c *DoHPacketConn) ReadFrom(p []byte) (n int, addr net.Addr, err error) {
	select {
	case <-c.closed:
		return 0, nil, net.ErrClosed
	case msg := <-c.recvQueue:
		n = copy(p, msg)
		return n, &net.UDPAddr{IP: net.ParseIP("1.1.1.1"), Port: 443}, nil
	}
}

func (c *DoHPacketConn) WriteTo(p []byte, _ net.Addr) (n int, err error) {
	select {
	case <-c.closed:
		return 0, net.ErrClosed
	default:
	}
	buf := make([]byte, len(p))
	copy(buf, p)
	select {
	case c.sendQueue <- buf:
		return len(p), nil
	case <-c.closed:
		return 0, net.ErrClosed
	default:
		// Bounded backpressure: drop newest when saturated (ARQ handles retry).
		return len(p), nil
	}
}

func isDNSMessageContentType(headerVal string) bool {
	if headerVal == "" {
		return false
	}
	mediaType, _, err := mime.ParseMediaType(headerVal)
	if err != nil {
		return strings.HasPrefix(strings.ToLower(strings.TrimSpace(headerVal)), "application/dns-message")
	}
	return strings.EqualFold(mediaType, "application/dns-message")
}

func (c *DoHPacketConn) sendHTTP(p []byte) {
	req, err := http.NewRequest(http.MethodPost, c.urlString, bytes.NewReader(p))
	if err != nil {
		return
	}
	req.Header.Set("Accept", "application/dns-message")
	req.Header.Set("Content-Type", "application/dns-message")

	resp, err := c.client.Do(req)
	if err != nil {
		return
	}
	defer resp.Body.Close()

	if resp.StatusCode == http.StatusOK && isDNSMessageContentType(resp.Header.Get("Content-Type")) {
		body, err := io.ReadAll(io.LimitReader(resp.Body, 65536))
		if err == nil && len(body) > 0 {
			select {
			case <-c.closed:
			case c.recvQueue <- body:
			default:
			}
		}
	}
}

func (c *DoHPacketConn) Close() error {
	c.closeOnce.Do(func() {
		close(c.closed)
	})
	c.wg.Wait()
	return nil
}

func (c *DoHPacketConn) LocalAddr() net.Addr                { return &net.UDPAddr{IP: net.IPv4zero, Port: 0} }
func (c *DoHPacketConn) SetDeadline(_ time.Time) error      { return nil }
func (c *DoHPacketConn) SetReadDeadline(_ time.Time) error  { return nil }
func (c *DoHPacketConn) SetWriteDeadline(_ time.Time) error { return nil }