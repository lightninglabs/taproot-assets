package rpcserver

import (
	"context"
	"sync"
	"sync/atomic"
	"testing"

	"github.com/lightninglabs/taproot-assets/authmailbox"
	"github.com/stretchr/testify/require"
	"golang.org/x/time/rate"
	"google.golang.org/grpc"
	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/status"
)

// captureRegistrar is a grpc.ServiceRegistrar that records the last
// ServiceDesc it was asked to register, so a test can reach in and invoke the
// (possibly wrapped) method handlers directly.
type captureRegistrar struct {
	desc *grpc.ServiceDesc
	impl interface{}
}

// RegisterService records the descriptor and implementation.
//
// NOTE: This is part of the grpc.ServiceRegistrar interface.
func (c *captureRegistrar) RegisterService(desc *grpc.ServiceDesc,
	impl interface{}) {

	c.desc = desc
	c.impl = impl
}

// markReady flips the server's ready flag, mimicking what Start does once all
// dependencies are wired up.
func markReady(r *RPCServer) {
	atomic.StoreInt32(&r.ready, 1)
}

// requireUnavailable asserts that the passed error is a gRPC Unavailable
// status error.
func requireUnavailable(t *testing.T, err error) {
	t.Helper()

	require.Error(t, err)
	require.Equal(t, codes.Unavailable, status.Code(err))
}

// TestCheckReady asserts that checkReady gates calls on the ready flag,
// returning an Unavailable status error until the server is marked ready.
func TestCheckReady(t *testing.T) {
	t.Parallel()

	r := NewRPCServer()

	// A freshly constructed server has not started, so the gate is closed.
	requireUnavailable(t, r.checkReady())

	// Once we flip the ready flag, the gate opens and the check is a noop.
	markReady(r)
	require.NoError(t, r.checkReady())
}

// TestReadyGatedRegistrarGatesHandlers asserts that every unary handler
// registered through the readyGatedRegistrar is wrapped with the readiness
// gate: before the server is ready the underlying handler is never reached and
// the call fails with Unavailable, and after it is ready the call dispatches
// through to the real handler.
func TestReadyGatedRegistrarGatesHandlers(t *testing.T) {
	t.Parallel()

	r := NewRPCServer()

	// The underlying handler records whether it ran and returns a sentinel
	// value so we can tell a real dispatch apart from a gated rejection.
	var handlerCalls int32
	const sentinel = "dispatched"
	innerHandler := func(_ interface{}, _ context.Context,
		_ func(interface{}) error,
		_ grpc.UnaryServerInterceptor) (interface{}, error) {

		atomic.AddInt32(&handlerCalls, 1)
		return sentinel, nil
	}

	// Register a one-method service through the gated registrar.
	capture := &captureRegistrar{}
	gated := newReadyGatedRegistrar(capture, r)
	desc := &grpc.ServiceDesc{
		ServiceName: "test.Service",
		HandlerType: (*interface{})(nil),
		Methods: []grpc.MethodDesc{
			{
				MethodName: "Method",
				Handler:    innerHandler,
			},
		},
	}
	gated.RegisterService(desc, r)

	require.NotNil(t, capture.desc)
	require.Len(t, capture.desc.Methods, 1)

	invoke := func() (interface{}, error) {
		return capture.desc.Methods[0].Handler(
			r, context.Background(), nil, nil,
		)
	}

	// Before the server is ready, the gate rejects the call and the
	// underlying handler is never reached.
	resp, err := invoke()
	requireUnavailable(t, err)
	require.Nil(t, resp)
	require.Equal(t, int32(0), atomic.LoadInt32(&handlerCalls))

	// After the server is ready, the call dispatches through to the real
	// handler.
	markReady(r)
	resp, err = invoke()
	require.NoError(t, err)
	require.Equal(t, sentinel, resp)
	require.Equal(t, int32(1), atomic.LoadInt32(&handlerCalls))
}

// TestReadyGatedRegistrarDoesNotMutateDesc asserts that the gated registrar
// wraps handlers on a copy of the ServiceDesc, leaving the caller's
// (package-level, process-shared) descriptor untouched.
func TestReadyGatedRegistrarDoesNotMutateDesc(t *testing.T) {
	t.Parallel()

	r := NewRPCServer()

	var origCalled bool
	origHandler := func(_ interface{}, _ context.Context,
		_ func(interface{}) error,
		_ grpc.UnaryServerInterceptor) (interface{}, error) {

		origCalled = true
		return nil, nil
	}

	desc := &grpc.ServiceDesc{
		ServiceName: "test.Service",
		Methods: []grpc.MethodDesc{
			{MethodName: "Method", Handler: origHandler},
		},
	}

	capture := &captureRegistrar{}
	newReadyGatedRegistrar(capture, r).RegisterService(desc, r)

	// The original descriptor must still point at the original handler, and
	// the registrar must have handed the underlying server a different,
	// wrapped descriptor.
	require.NotSame(t, desc, capture.desc)
	_, err := desc.Methods[0].Handler(r, context.Background(), nil, nil)
	require.NoError(t, err)
	require.True(t, origCalled)
}

// TestReadinessGateConcurrent exercises the gate from many goroutines while the
// ready flag is flipped, asserting (under -race) that publishing readiness via
// the atomic store is free of data races and that a gated handler never reaches
// the underlying handler before the flag is set.
func TestReadinessGateConcurrent(t *testing.T) {
	t.Parallel()

	r := NewRPCServer()

	// The underlying handler dereferences the rate limiter, exactly like
	// the real Universe handlers do. This is the original crash site: if
	// the gate ever dispatches before the limiter is wired up, this
	// panics on a nil pointer (and, lacking the atomic barrier, the race
	// detector flags the read against the limiter write in the main
	// goroutine).
	innerHandler := func(_ interface{}, _ context.Context,
		_ func(interface{}) error,
		_ grpc.UnaryServerInterceptor) (interface{}, error) {

		_ = r.proofQueryRateLimiter.Limit()
		return nil, nil
	}

	capture := &captureRegistrar{}
	desc := &grpc.ServiceDesc{
		ServiceName: "test.Service",
		Methods: []grpc.MethodDesc{
			{MethodName: "Method", Handler: innerHandler},
		},
	}
	newReadyGatedRegistrar(capture, r).RegisterService(desc, r)
	handler := capture.desc.Methods[0].Handler

	// Track how the calls resolved so we can assert on the main goroutine,
	// since testify's FailNow is not safe to call from a spawned goroutine.
	var dispatched, gated int32

	var wg sync.WaitGroup
	for i := 0; i < 50; i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()

			// Either the gate rejects us (server not ready yet) or
			// we dispatch after ready; both are valid, but we must
			// never panic or trip the race detector.
			_, err := handler(r, context.Background(), nil, nil)
			switch {
			case err == nil:
				atomic.AddInt32(&dispatched, 1)
			case status.Code(err) == codes.Unavailable:
				atomic.AddInt32(&gated, 1)
			default:
				atomic.AddInt32(&gated, -1000)
			}
		}()
	}

	// Concurrently mark the server ready, just as Start would. The rate
	// limiter must be initialized before the flag is set so that any
	// handler observing ready also observes a non-nil limiter.
	r.proofQueryRateLimiter = rate.NewLimiter(rate.Inf, 1)
	markReady(r)

	wg.Wait()

	// Every call must have resolved to either a clean dispatch or an
	// Unavailable rejection; no call may have produced any other error.
	require.Equal(t, int32(50), dispatched+gated)
	require.GreaterOrEqual(t, gated, int32(0))
}

// TestReadyGatedRegistrarGatesStreams asserts that every stream handler
// registered through the readyGatedRegistrar is wrapped with the readiness
// gate, and keeps its stream properties.
func TestReadyGatedRegistrarGatesStreams(t *testing.T) {
	t.Parallel()

	r := NewRPCServer()

	var handlerCalls int32
	innerHandler := func(_ interface{}, _ grpc.ServerStream) error {
		atomic.AddInt32(&handlerCalls, 1)
		return nil
	}

	capture := &captureRegistrar{}
	desc := &grpc.ServiceDesc{
		ServiceName: "test.Service",
		Streams: []grpc.StreamDesc{
			{
				StreamName:    "Stream",
				Handler:       innerHandler,
				ServerStreams: true,
			},
		},
	}
	newReadyGatedRegistrar(capture, r).RegisterService(desc, r)

	require.NotNil(t, capture.desc)
	require.Len(t, capture.desc.Streams, 1)

	stream := capture.desc.Streams[0]
	require.Equal(t, "Stream", stream.StreamName)
	require.True(t, stream.ServerStreams)
	require.False(t, stream.ClientStreams)

	// Before the server is ready, the gate rejects the stream and the
	// underlying handler is never reached.
	requireUnavailable(t, stream.Handler(r, nil))
	require.Equal(t, int32(0), atomic.LoadInt32(&handlerCalls))

	// After the server is ready, the stream dispatches through to the real
	// handler.
	markReady(r)
	require.NoError(t, stream.Handler(r, nil))
	require.Equal(t, int32(1), atomic.LoadInt32(&handlerCalls))
}

// recordRegistrar is a grpc.ServiceRegistrar that records every ServiceDesc it
// is asked to register.
type recordRegistrar struct {
	descs []*grpc.ServiceDesc
}

// RegisterService records the descriptor.
//
// NOTE: This is part of the grpc.ServiceRegistrar interface.
func (c *recordRegistrar) RegisterService(desc *grpc.ServiceDesc,
	_ interface{}) {

	c.descs = append(c.descs, desc)
}

// TestRegisterWithGrpcServerGatesAllServices asserts that every unary method
// and stream of every service the RPC server registers is gated on readiness,
// so no call can reach a handler before Start has wired up its dependencies.
func TestRegisterWithGrpcServerGatesAllServices(t *testing.T) {
	t.Parallel()

	r := NewRPCServer()

	record := &recordRegistrar{}
	require.NoError(t, r.RegisterWithGrpcServer(record))

	services := make(map[string]struct{})
	for _, desc := range record.descs {
		services[desc.ServiceName] = struct{}{}

		// The gate runs before the handler touches any of its
		// arguments, so nil arguments are fine here.
		for _, method := range desc.Methods {
			_, err := method.Handler(
				r, context.Background(), nil, nil,
			)
			requireUnavailable(t, err)
		}

		for _, stream := range desc.Streams {
			requireUnavailable(t, stream.Handler(r, nil))
		}
	}

	require.Contains(t, services, "taprpc.TaprootAssets")
	require.Contains(t, services, "universerpc.Universe")
}

// TestMailboxGatedUntilStarted asserts that the mailbox service, registered
// through a gate on the mailbox server's readiness, refuses calls with
// Unavailable until the server is started, instead of reaching a handler
// without its config.
func TestMailboxGatedUntilStarted(t *testing.T) {
	t.Parallel()

	mbox := authmailbox.NewServer()
	t.Cleanup(func() {
		require.NoError(t, mbox.Stop())
	})

	capture := &captureRegistrar{}
	require.NoError(t, mbox.RegisterWithGrpcServer(
		NewGatedRegistrar(capture, mbox.CheckReady),
	))

	var info *grpc.MethodDesc
	for i := range capture.desc.Methods {
		if capture.desc.Methods[i].MethodName == "MailboxInfo" {
			info = &capture.desc.Methods[i]
		}
	}
	require.NotNil(t, info)

	dec := func(interface{}) error { return nil }
	_, err := info.Handler(capture.impl, context.Background(), dec, nil)
	requireUnavailable(t, err)

	require.NoError(t, mbox.Start(&authmailbox.ServerConfig{}))
	require.NoError(t, mbox.CheckReady())
}
