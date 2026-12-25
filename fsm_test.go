package corebgp

import (
	"errors"
	"net"
	"net/netip"
	"strconv"
	"sync"
	"testing"
	"time"
)

type testSessionPlugin struct {
	establishedCh chan UpdateMessageWriter
	closedCh      chan struct{}
}

func newTestSessionPlugin() *testSessionPlugin {
	return &testSessionPlugin{
		establishedCh: make(chan UpdateMessageWriter, 4),
		closedCh:      make(chan struct{}, 4),
	}
}

func (p *testSessionPlugin) GetCapabilities(_ PeerConfig) []Capability {
	return []Capability{NewMPExtensionsCapability(AFI_IPV4, SAFI_UNICAST)}
}

func (p *testSessionPlugin) OnOpenMessage(_ PeerConfig, _ netip.Addr, _ []Capability) *Notification {
	return nil
}

func (p *testSessionPlugin) OnEstablished(_ PeerConfig, writer UpdateMessageWriter) UpdateMessageHandler {
	p.establishedCh <- writer
	return func(_ PeerConfig, _ []byte) *Notification {
		return nil
	}
}

func (p *testSessionPlugin) OnClose(_ PeerConfig) {
	p.closedCh <- struct{}{}
}

func startPassiveTestServer(t *testing.T, port int) (*Server, int, *testSessionPlugin, func()) {
	t.Helper()
	lis, err := net.Listen("tcp", net.JoinHostPort("127.0.0.1", strconv.Itoa(port)))
	if err != nil {
		t.Fatalf("listen passive peer: %v", err)
	}
	actualPort := lis.Addr().(*net.TCPAddr).Port

	srv, err := NewServer(netip.MustParseAddr("192.0.2.2"))
	if err != nil {
		lis.Close()
		t.Fatalf("NewServer passive: %v", err)
	}
	plugin := newTestSessionPlugin()
	err = srv.AddPeer(PeerConfig{
		RemoteAddress: netip.MustParseAddr("127.0.0.1"),
		LocalAS:       65002,
		RemoteAS:      65001,
	}, plugin, WithPassive(), WithHoldTime(30))
	if err != nil {
		lis.Close()
		t.Fatalf("AddPeer passive: %v", err)
	}

	serveErrCh := make(chan error, 1)
	go func() {
		serveErrCh <- srv.Serve([]net.Listener{lis})
	}()

	var stopOnce sync.Once
	stop := func() {
		stopOnce.Do(func() {
			done := make(chan struct{})
			go func() {
				srv.Close()
				close(done)
			}()
			select {
			case <-done:
			case <-time.After(5 * time.Second):
				t.Errorf("passive Server.Close() timed out")
				return
			}
			if serveErr := <-serveErrCh; !errors.Is(serveErr, ErrServerClosed) {
				t.Errorf("passive Serve() = %v, want %v", serveErr, ErrServerClosed)
			}
		})
	}
	t.Cleanup(stop)
	return srv, actualPort, plugin, stop
}

func startActiveTestServer(t *testing.T, remotePort int) (*Server, *testSessionPlugin, func()) {
	t.Helper()
	srv, err := NewServer(netip.MustParseAddr("192.0.2.1"))
	if err != nil {
		t.Fatalf("NewServer active: %v", err)
	}
	plugin := newTestSessionPlugin()
	err = srv.AddPeer(PeerConfig{
		RemoteAddress: netip.MustParseAddr("127.0.0.1"),
		LocalAS:       65001,
		RemoteAS:      65002,
	}, plugin,
		WithPort(remotePort),
		WithHoldTime(30),
		WithConnectRetryTime(100*time.Millisecond),
		WithIdleHoldTime(20*time.Millisecond),
	)
	if err != nil {
		t.Fatalf("AddPeer active: %v", err)
	}

	serveErrCh := make(chan error, 1)
	go func() {
		serveErrCh <- srv.Serve(nil)
	}()

	var stopOnce sync.Once
	stop := func() {
		stopOnce.Do(func() {
			done := make(chan struct{})
			go func() {
				srv.Close()
				close(done)
			}()
			select {
			case <-done:
			case <-time.After(5 * time.Second):
				t.Errorf("active Server.Close() timed out")
				return
			}
			if serveErr := <-serveErrCh; !errors.Is(serveErr, ErrServerClosed) {
				t.Errorf("active Serve() = %v, want %v", serveErr, ErrServerClosed)
			}
		})
	}
	t.Cleanup(stop)
	return srv, plugin, stop
}

func waitEstablished(t *testing.T, ch <-chan UpdateMessageWriter) UpdateMessageWriter {
	t.Helper()
	select {
	case w := <-ch:
		return w
	case <-time.After(5 * time.Second):
		t.Fatal("timed out waiting for peer to reach Established")
		return nil
	}
}

func waitClosed(t *testing.T, ch <-chan struct{}) {
	t.Helper()
	select {
	case <-ch:
	case <-time.After(5 * time.Second):
		t.Fatal("timed out waiting for peer OnClose")
	}
}

// Reconnecting an outbound FSM after sending an UPDATE must wait for the
// previous session's keepalive manager goroutine to exit before openSent
// mutates f.holdTime, f.keepAliveInterval, and f.keepAliveTimer.
func TestFSMReconnectSynchronizesKeepAliveManager(t *testing.T) {
	_, port, _, stopPassive1 := startPassiveTestServer(t, 0)
	_, activePlugin, stopActive := startActiveTestServer(t, port)

	writer1 := waitEstablished(t, activePlugin.establishedCh)
	// Sending an UPDATE triggers resetKATimerCh so the keepalive manager reads
	// f.holdTime, f.keepAliveTimer, and f.keepAliveInterval.
	if err := writer1.WriteUpdate([]byte{0, 0, 0, 0}); err != nil {
		t.Fatalf("first WriteUpdate: %v", err)
	}

	stopPassive1()
	waitClosed(t, activePlugin.closedCh)

	_, _, _, stopPassive2 := startPassiveTestServer(t, port)
	writer2 := waitEstablished(t, activePlugin.establishedCh)
	if err := writer2.WriteUpdate([]byte{0, 0, 0, 0}); err != nil {
		t.Fatalf("second WriteUpdate after reconnect: %v", err)
	}

	stopActive()
	waitClosed(t, activePlugin.closedCh)
	stopPassive2()
}

// Closing a server while writers concurrently call WriteUpdate must unblock
// writers and finish Server.Close() without hanging.
func TestFSMCloseWithConcurrentWriteUpdate(t *testing.T) {
	_, port, _, stopPassive := startPassiveTestServer(t, 0)
	_, activePlugin, stopActive := startActiveTestServer(t, port)

	writer := waitEstablished(t, activePlugin.establishedCh)

	stopWriters := make(chan struct{})
	wroteCh := make(chan struct{}, 1)
	var wg sync.WaitGroup
	for i := 0; i < 4; i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			for {
				select {
				case <-stopWriters:
					return
				default:
					if err := writer.WriteUpdate([]byte{0, 0, 0, 0}); err != nil {
						return
					}
					select {
					case wroteCh <- struct{}{}:
					default:
					}
				}
			}
		}()
	}

	select {
	case <-wroteCh:
	case <-time.After(5 * time.Second):
		t.Fatal("timed out waiting for concurrent WriteUpdate to start")
	}
	stopActive()
	close(stopWriters)
	waitClosed(t, activePlugin.closedCh)

	writersDone := make(chan struct{})
	go func() {
		wg.Wait()
		close(writersDone)
	}()
	select {
	case <-writersDone:
	case <-time.After(5 * time.Second):
		t.Fatal("concurrent WriteUpdate goroutines did not exit after Server.Close()")
	}

	stopPassive()
}
