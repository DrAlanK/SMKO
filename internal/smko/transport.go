// ==============================================================================
// SMKO Hybrid DNS Transport
// Transport: Authenticated X25519 Handshake + Encrypted ARQ over UDP/DNS Wire
// ==============================================================================

package smko

import (
	"crypto/rand"
	"encoding/binary"
	"errors"
	"fmt"
	"net"
	"sync"
	"time"
)

const (
	// HelloPayloadSize = clientEphemeralPub(32) + clientSalt(16) = 48 bytes.
	HelloPayloadSize = KeySize + 16
	// HelloAckPayloadSize = serverEphemeralPub(32) + serverSalt(16) = 48 bytes.
	HelloAckPayloadSize = KeySize + 16
)

var (
	ErrHandshakeFailed = errors.New("smko: session handshake failed")
	ErrSessionClosed   = errors.New("smko: session closed")
	ErrUnknownSession  = errors.New("smko: unknown session id")
)

// ServerConfig configures an SMKO transport server.
type ServerConfig struct {
	ListenAddr string
	Domain     string
	PSK        []byte
	OnData     func(sessionID uint32, payload []byte) []byte
}

// ServerSession represents one authenticated SMKO client session on the server.
type ServerSession struct {
	ID     uint32
	Cipher *SessionCipher
	ARQ    *ARQWindow
}

// Server implements the SMKO v1 encrypted DNS-wire transport listener.
type Server struct {
	cfg      ServerConfig
	conn     *net.UDPConn
	mu       sync.RWMutex
	sessions map[uint32]*ServerSession
	closed   chan struct{}
	wg       sync.WaitGroup
}

// NewServer binds the UDP listener and prepares an SMKO v1 server.
func NewServer(cfg ServerConfig) (*Server, error) {
	addr, err := net.ResolveUDPAddr("udp", cfg.ListenAddr)
	if err != nil {
		return nil, err
	}
	conn, err := net.ListenUDP("udp", addr)
	if err != nil {
		return nil, err
	}
	return &Server{
		cfg:      cfg,
		conn:     conn,
		sessions: make(map[uint32]*ServerSession),
		closed:   make(chan struct{}),
	}, nil
}

// Addr returns the bound UDP address.
func (s *Server) Addr() net.Addr {
	return s.conn.LocalAddr()
}

// Start begins serving SMKO v1 packets until Close is called.
func (s *Server) Start() {
	s.wg.Add(1)
	go func() {
		defer s.wg.Done()
		buf := make([]byte, 65535)
		for {
			n, remote, err := s.conn.ReadFromUDP(buf)
			if err != nil {
				select {
				case <-s.closed:
					return
				default:
					continue
				}
			}
			pkt := make([]byte, n)
			copy(pkt, buf[:n])
			if resp := s.HandlePacket(pkt); len(resp) > 0 {
				_, _ = s.conn.WriteToUDP(resp, remote)
			}
		}
	}()
}

// Close shuts down the SMKO server listener.
func (s *Server) Close() error {
	select {
	case <-s.closed:
		return nil
	default:
		close(s.closed)
	}
	err := s.conn.Close()
	s.wg.Wait()
	return err
}

// HandlePacket decodes a raw SMKO wire packet (plaintext Hello or AEAD-sealed frame)
// and returns the raw response packet (or nil to silently drop invalid/replayed packets).
func (s *Server) HandlePacket(packet []byte) []byte {
	// Fast path: check if packet is an unencrypted FrameHello handshake request.
	if len(packet) >= FrameHeaderSize && packet[0] == ProtocolVersion && FrameType(packet[1]) == FrameHello {
		frame, err := UnmarshalFrame(packet)
		if err != nil || len(frame.Payload) != HelloPayloadSize {
			return nil
		}
		var clientPub [KeySize]byte
		copy(clientPub[:], frame.Payload[0:KeySize])
		clientSalt := frame.Payload[KeySize:HelloPayloadSize]

		serverKP, err := GenerateKeyPair()
		if err != nil {
			return nil
		}
		shared, err := ComputeSharedSecret(serverKP.Private, clientPub)
		if err != nil {
			return nil
		}
		var serverSalt [16]byte
		if _, err := rand.Read(serverSalt[:]); err != nil {
			return nil
		}
		salt := make([]byte, 0, 32)
		salt = append(salt, clientSalt...)
		salt = append(salt, serverSalt[:]...)

		sessionID := frame.SessionID
		if sessionID == 0 {
			var sidBuf [4]byte
			_, _ = rand.Read(sidBuf[:])
			sessionID = binary.BigEndian.Uint32(sidBuf[:])
			if sessionID == 0 {
				sessionID = 1
			}
		}

		sc, err := DeriveSessionCipher(shared, s.cfg.PSK, salt, true)
		if err != nil {
			return nil
		}
		sess := &ServerSession{
			ID:     sessionID,
			Cipher: sc,
			ARQ:    NewARQWindow(nil),
		}
		s.mu.Lock()
		s.sessions[sessionID] = sess
		s.mu.Unlock()

		ackPayload := make([]byte, HelloAckPayloadSize)
		copy(ackPayload[0:KeySize], serverKP.Public[:])
		copy(ackPayload[KeySize:HelloAckPayloadSize], serverSalt[:])
		ack := Frame{
			Version:   ProtocolVersion,
			Type:      FrameHelloAck,
			SessionID: sessionID,
			Payload:   ackPayload,
		}
		return ack.Marshal()
	}

	// Authenticated post-handshake packet: [sessionID:u32][sealed AEAD frame].
	if len(packet) < 4+NonceCounterSize+AEADTagSize {
		return nil
	}
	sessionID := binary.BigEndian.Uint32(packet[0:4])
	s.mu.RLock()
	sess, ok := s.sessions[sessionID]
	s.mu.RUnlock()
	if !ok {
		return nil
	}

	aad := packet[0:4]
	plaintext, err := sess.Cipher.Open(packet[4:], aad)
	if err != nil {
		return nil
	}
	frame, err := UnmarshalFrame(plaintext)
	if err != nil || frame.SessionID != sessionID {
		return nil
	}

	switch frame.Type {
	case FramePing:
		pong := Frame{
			Version:   ProtocolVersion,
			Type:      FramePong,
			SessionID: sessionID,
			Seq:       frame.Seq,
			Payload:   frame.Payload,
		}
		return wrapSealed(sessionID, sess.Cipher, pong.Marshal())

	case FrameClose:
		s.mu.Lock()
		delete(s.sessions, sessionID)
		s.mu.Unlock()
		ack := Frame{
			Version:   ProtocolVersion,
			Type:      FrameAck,
			SessionID: sessionID,
			Ack:       frame.Seq,
		}
		return wrapSealed(sessionID, sess.Cipher, ack.Marshal())

	case FrameData:
		delivered, cumAck, sack := sess.ARQ.Receive(frame.Seq, frame.Payload)
		var respPayload []byte
		if s.cfg.OnData != nil {
			for _, msg := range delivered {
				if reply := s.cfg.OnData(sessionID, msg); len(reply) > 0 {
					respPayload = append(respPayload, reply...)
				}
			}
		}
		ack := Frame{
			Version:   ProtocolVersion,
			Type:      FrameAck,
			SessionID: sessionID,
			Ack:       cumAck,
			SACK:      sack,
			Payload:   respPayload,
		}
		return wrapSealed(sessionID, sess.Cipher, ack.Marshal())

	default:
		return nil
	}
}

// ClientSession represents an authenticated SMKO v1 client connection.
type ClientSession struct {
	ID     uint32
	conn   *net.UDPConn
	cipher *SessionCipher
	arq    *ARQWindow
}

// Dial performs an X25519 authenticated handshake with an SMKO v1 server.
func Dial(serverAddr string, psk []byte, timeout time.Duration) (*ClientSession, error) {
	addr, err := net.ResolveUDPAddr("udp", serverAddr)
	if err != nil {
		return nil, err
	}
	conn, err := net.DialUDP("udp", nil, addr)
	if err != nil {
		return nil, err
	}

	kp, err := GenerateKeyPair()
	if err != nil {
		_ = conn.Close()
		return nil, err
	}
	var clientSalt [16]byte
	if _, err := rand.Read(clientSalt[:]); err != nil {
		_ = conn.Close()
		return nil, err
	}
	var sidBuf [4]byte
	if _, err := rand.Read(sidBuf[:]); err != nil {
		_ = conn.Close()
		return nil, err
	}
	sessionID := binary.BigEndian.Uint32(sidBuf[:])
	if sessionID == 0 {
		sessionID = 1
	}

	helloPayload := make([]byte, HelloPayloadSize)
	copy(helloPayload[0:KeySize], kp.Public[:])
	copy(helloPayload[KeySize:HelloPayloadSize], clientSalt[:])
	hello := Frame{
		Version:   ProtocolVersion,
		Type:      FrameHello,
		SessionID: sessionID,
		Payload:   helloPayload,
	}

	if err := conn.SetDeadline(time.Now().Add(timeout)); err != nil {
		_ = conn.Close()
		return nil, err
	}
	if _, err := conn.Write(hello.Marshal()); err != nil {
		_ = conn.Close()
		return nil, err
	}

	buf := make([]byte, 4096)
	n, err := conn.Read(buf)
	if err != nil {
		_ = conn.Close()
		return nil, fmt.Errorf("%w: %v", ErrHandshakeFailed, err)
	}
	ackFrame, err := UnmarshalFrame(buf[:n])
	if err != nil || ackFrame.Type != FrameHelloAck || len(ackFrame.Payload) != HelloAckPayloadSize {
		_ = conn.Close()
		return nil, ErrHandshakeFailed
	}

	var serverPub [KeySize]byte
	copy(serverPub[:], ackFrame.Payload[0:KeySize])
	serverSalt := ackFrame.Payload[KeySize:HelloAckPayloadSize]

	shared, err := ComputeSharedSecret(kp.Private, serverPub)
	if err != nil {
		_ = conn.Close()
		return nil, err
	}
	salt := make([]byte, 0, 32)
	salt = append(salt, clientSalt[:]...)
	salt = append(salt, serverSalt...)

	sc, err := DeriveSessionCipher(shared, psk, salt, false)
	if err != nil {
		_ = conn.Close()
		return nil, err
	}

	return &ClientSession{
		ID:     ackFrame.SessionID,
		conn:   conn,
		cipher: sc,
		arq:    NewARQWindow(nil),
	}, nil
}

// SendData sends an AEAD-encrypted data frame, waits for the authenticated ACK/SACK,
// updates adaptive RTT/RTO, and returns any inline reply payload.
func (c *ClientSession) SendData(payload []byte, timeout time.Duration) ([]byte, error) {
	now := time.Now()
	seq := c.arq.QueueSend(payload, now)
	frame := Frame{
		Version:   ProtocolVersion,
		Type:      FrameData,
		SessionID: c.ID,
		Seq:       seq,
		Payload:   payload,
	}
	wire := wrapSealed(c.ID, c.cipher, frame.Marshal())
	if wire == nil {
		return nil, ErrAuthFailed
	}
	if err := c.conn.SetDeadline(time.Now().Add(timeout)); err != nil {
		return nil, err
	}
	if _, err := c.conn.Write(wire); err != nil {
		return nil, err
	}

	buf := make([]byte, 65535)
	n, err := c.conn.Read(buf)
	if err != nil {
		return nil, err
	}
	if n < 4+NonceCounterSize+AEADTagSize {
		return nil, ErrAuthFailed
	}
	respPlain, err := c.cipher.Open(buf[4:n], buf[0:4])
	if err != nil {
		return nil, err
	}
	respFrame, err := UnmarshalFrame(respPlain)
	if err != nil {
		return nil, err
	}
	c.arq.ProcessAck(respFrame.Ack, respFrame.SACK, time.Now())
	return respFrame.Payload, nil
}

// Close sends an authenticated FrameClose and closes the UDP socket.
func (c *ClientSession) Close() error {
	frame := Frame{
		Version:   ProtocolVersion,
		Type:      FrameClose,
		SessionID: c.ID,
	}
	if wire := wrapSealed(c.ID, c.cipher, frame.Marshal()); wire != nil {
		_ = c.conn.SetWriteDeadline(time.Now().Add(200 * time.Millisecond))
		_, _ = c.conn.Write(wire)
	}
	return c.conn.Close()
}

func wrapSealed(sessionID uint32, sc *SessionCipher, plaintext []byte) []byte {
	var aad [4]byte
	binary.BigEndian.PutUint32(aad[:], sessionID)
	sealed, err := sc.Seal(plaintext, aad[:])
	if err != nil {
		return nil
	}
	out := make([]byte, 4+len(sealed))
	copy(out[0:4], aad[:])
	copy(out[4:], sealed)
	return out
}
