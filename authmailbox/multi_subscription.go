package authmailbox

import (
	"context"
	"fmt"
	"net/url"
	"sync"

	"github.com/lightninglabs/taproot-assets/asset"
	"github.com/lightningnetwork/lnd/keychain"
)

const (
	// maxMsgQueueSize is the maximum number of received message bundles
	// buffered across all mailbox subscriptions. Once full, producers block
	// until the custodian consumes a bundle. This bounds memory without
	// discarding mailbox deliveries.
	//
	// This is a bundle count rather than a count of the individual mailbox
	// messages contained in those bundles.
	maxMsgQueueSize = 1010
)

// boundedMessageQueue is the backpressure boundary between mailbox receive
// streams and their single consumer. Its channel is deliberately private so
// producers and consumers can only obtain directionally typed views of it.
type boundedMessageQueue struct {
	messages chan *ReceivedMessages
}

// newBoundedMessageQueue creates the fixed-capacity mailbox message queue.
// Keeping the capacity out of the constructor's arguments prevents production
// callers from accidentally constructing an unbounded or zero-sized queue.
func newBoundedMessageQueue() *boundedMessageQueue {
	return &boundedMessageQueue{
		messages: make(chan *ReceivedMessages, maxMsgQueueSize),
	}
}

// ChanIn returns the send-only producer side of the queue.
func (q *boundedMessageQueue) ChanIn() chan<- *ReceivedMessages {
	return q.messages
}

// ChanOut returns the receive-only consumer side of the queue.
func (q *boundedMessageQueue) ChanOut() <-chan *ReceivedMessages {
	return q.messages
}

// clientSubscriptions holds the subscriptions and cancel functions for a
// specific mailbox client.
type clientSubscriptions struct {
	// client is the mailbox client that this subscription belongs to.
	client *Client

	// subscriptions holds the active subscriptions for this client, keyed
	// by the serialized public key of the receiver.
	subscriptions map[asset.SerializedKey]ReceiveSubscription

	// cancels holds the cancel functions for each subscription, also keyed
	// by the serialized public key of the receiver.
	cancels map[asset.SerializedKey]context.CancelFunc
}

// MultiSubscription is a subscription manager that can handle multiple mailbox
// clients, allowing subscriptions to different accounts across different
// mailbox servers. It manages subscriptions and message queues for each client
// and provides a unified interface for receiving messages.
type MultiSubscription struct {
	// baseClientConfig holds the basic configuration for the mailbox
	// clients. All fields except the ServerAddress are used to create
	// new mailbox clients when needed.
	baseClientConfig ClientConfig

	// clients holds the active mailbox clients, keyed by their server URL.
	clients map[url.URL]*clientSubscriptions

	// msgQueue is the bounded queue that holds received messages from all
	// subscriptions across all clients. This allows for a unified message
	// channel that can be used to receive messages from any subscribed
	// account, regardless of which mailbox server it belongs to.
	msgQueue *boundedMessageQueue

	sync.RWMutex
}

// NewMultiSubscription creates a new MultiSubscription instance.
func NewMultiSubscription(baseClientConfig ClientConfig) *MultiSubscription {
	return &MultiSubscription{
		baseClientConfig: baseClientConfig,
		clients:          make(map[url.URL]*clientSubscriptions),
		msgQueue:         newBoundedMessageQueue(),
	}
}

// Subscribe adds a new subscription for the specified client URL and receiver
// key. It starts a new mailbox client if one does not already exist for the
// given URL. The subscription will receive messages that match the provided
// filter and will send them to the shared message queue.
func (m *MultiSubscription) Subscribe(ctx context.Context, serverURL url.URL,
	receiverKey keychain.KeyDescriptor, filter MessageFilter) error {

	// We hold the mutex for access to common resources.
	m.Lock()
	cfgCopy := m.baseClientConfig
	client, ok := m.clients[serverURL]

	// If this is the first time we're seeing a server URL, we first create
	// a network connection to the mailbox server. The client is only kept
	// once it has started, as a client that failed to start has no
	// connection to use.
	if !ok {
		cfgCopy.ServerAddress = serverURL.Host

		mboxClient := NewClient(&cfgCopy)
		err := mboxClient.Start()
		if err != nil {
			m.Unlock()
			return fmt.Errorf("unable to create mailbox client: %w",
				err)
		}

		client = &clientSubscriptions{
			client: mboxClient,
			subscriptions: make(
				map[asset.SerializedKey]ReceiveSubscription,
			),
			cancels: make(
				map[asset.SerializedKey]context.CancelFunc,
			),
		}
		m.clients[serverURL] = client
	}

	// We release the lock here again, because StartAccountSubscription
	// might block for a while, and we don't want to hold the lock
	// unnecessarily long.
	m.Unlock()

	ctx, cancel := context.WithCancel(ctx)
	subscription, err := client.client.StartAccountSubscription(
		ctx, m.msgQueue.ChanIn(), receiverKey, filter,
	)
	if err != nil {
		cancel()
		return fmt.Errorf("unable to start mailbox subscription: %w",
			err)
	}

	// We hold the lock again to safely add the subscription and cancel
	// function to the client's maps.
	m.Lock()
	key := asset.ToSerialized(receiverKey.PubKey)
	client.subscriptions[key] = subscription
	client.cancels[key] = cancel
	m.Unlock()

	return nil
}

// MessageChan returns a channel that can be used to receive messages from all
// subscriptions across all mailbox clients. This channel will receive
// ReceivedMessages, which contain the messages and their associated
// metadata, such as the sender and receiver keys.
func (m *MultiSubscription) MessageChan() <-chan *ReceivedMessages {
	return m.msgQueue.ChanOut()
}

// RemoveMessages requests the mailbox server at the given URL to delete one or
// more messages belonging to the given receiver. If no client exists for the
// given URL, an error is returned.
func (m *MultiSubscription) RemoveMessages(ctx context.Context,
	serverURL url.URL, receiverKey keychain.KeyDescriptor,
	messageIDs []uint64) (uint64, error) {

	m.RLock()
	client, ok := m.clients[serverURL]
	m.RUnlock()

	if !ok {
		return 0, fmt.Errorf("no client for server %s", serverURL.Host)
	}

	return client.client.RemoveMessages(ctx, receiverKey, messageIDs)
}

// Stop stops all active subscriptions and mailbox clients. It cancels all
// active subscription contexts and waits for all clients to stop gracefully.
func (m *MultiSubscription) Stop() error {
	log.Info("Stopping all mailbox clients and subscriptions...")

	m.RLock()
	defer m.RUnlock()

	var lastErr error
	for _, client := range m.clients {
		for _, cancel := range client.cancels {
			cancel()
		}

		for _, sub := range client.subscriptions {
			err := sub.Stop()
			if err != nil {
				log.Errorf("Error stopping subscription: %v",
					err)
				lastErr = err
			}
		}

		if err := client.client.Stop(); err != nil {
			log.Errorf("Error stopping client: %v", err)
			lastErr = err
		}
	}

	return lastErr
}
