// Package policystream manages a gRPC streaming connection to receive
// real-time policy updates from the backend.
package policystream

import (
	"context"
	"encoding/json"
	"io"
	"sync"
	"time"

	"go.uber.org/zap"
	"google.golang.org/grpc"
	"google.golang.org/grpc/credentials/insecure"
	"google.golang.org/grpc/metadata"

	"github.com/adserosecurity/bellator-agent/internal/hookdaemon"
	pb "github.com/adserosecurity/bellator-agent/pkg/proto/bellator/v1"
)

// Stream manages the StreamPolicies gRPC connection and updates
// the hook daemon's policy cache on each PolicyUpdate.
type Stream struct {
	logger     *zap.Logger
	serverAddr string
	deviceID   string
	tenantID   string
	insecure   bool
	cache      *hookdaemon.PolicyCache

	cancel context.CancelFunc
	wg     sync.WaitGroup
}

// NewStream creates a new policy stream client.
func NewStream(serverAddr, deviceID, tenantID string, insecureConn bool, cache *hookdaemon.PolicyCache, logger *zap.Logger) *Stream {
	return &Stream{
		logger:     logger.Named("policy_stream"),
		serverAddr: serverAddr,
		deviceID:   deviceID,
		tenantID:   tenantID,
		insecure:   insecureConn,
		cache:      cache,
	}
}

// Start begins the policy stream with automatic reconnection.
func (s *Stream) Start(ctx context.Context) {
	ctx, s.cancel = context.WithCancel(ctx)

	s.wg.Add(1)
	go func() {
		defer s.wg.Done()
		s.streamLoop(ctx)
	}()

	s.logger.Info("policy stream started", zap.String("server", s.serverAddr))
}

// Stop shuts down the policy stream.
func (s *Stream) Stop() {
	if s.cancel != nil {
		s.cancel()
	}
	s.wg.Wait()
}

// streamLoop connects and reconnects with exponential backoff.
func (s *Stream) streamLoop(ctx context.Context) {
	backoff := 1 * time.Second
	maxBackoff := 60 * time.Second

	for {
		select {
		case <-ctx.Done():
			return
		default:
		}

		err := s.connectAndStream(ctx)
		if err == nil || ctx.Err() != nil {
			return
		}

		s.logger.Warn("policy stream disconnected, reconnecting",
			zap.Error(err),
			zap.Duration("backoff", backoff),
		)

		select {
		case <-ctx.Done():
			return
		case <-time.After(backoff):
		}

		// Exponential backoff
		backoff *= 2
		if backoff > maxBackoff {
			backoff = maxBackoff
		}
	}
}

// connectAndStream opens a single StreamPolicies connection and processes updates.
func (s *Stream) connectAndStream(ctx context.Context) error {
	var opts []grpc.DialOption
	if s.insecure {
		opts = append(opts, grpc.WithTransportCredentials(insecure.NewCredentials()))
	}

	conn, err := grpc.NewClient(s.serverAddr, opts...)
	if err != nil {
		return err
	}
	defer conn.Close()

	client := pb.NewIngestionServiceClient(conn)

	streamCtx := ctx
	if s.tenantID != "" {
		streamCtx = metadata.AppendToOutgoingContext(ctx, "tenant-id", s.tenantID)
	}

	stream, err := client.StreamPolicies(streamCtx, &pb.PolicyStreamRequest{
		DeviceId: s.deviceID,
	})
	if err != nil {
		return err
	}

	s.logger.Info("policy stream connected")

	for {
		update, err := stream.Recv()
		if err == io.EOF {
			return nil
		}
		if err != nil {
			return err
		}

		s.handlePolicyUpdate(update)
	}
}

// handlePolicyUpdate applies a policy change to the local cache.
func (s *Stream) handlePolicyUpdate(update *pb.PolicyUpdate) {
	policy := update.Policy
	if policy == nil {
		return
	}

	switch update.UpdateType {
	case "add", "update":
		rule := &hookdaemon.PolicyRule{
			PolicyID:    policy.PolicyId,
			Name:        policy.Name,
			RuleType:    policy.RuleType,
			Enforcement: policy.Enforcement,
			RuleConfig:  json.RawMessage(policy.RuleConfig),
			Priority:    int(policy.Priority),
		}
		s.cache.Set(rule)
		s.logger.Info("policy updated in cache",
			zap.String("policy", policy.Name),
			zap.String("type", update.UpdateType),
		)

	case "remove":
		s.cache.Remove(policy.PolicyId)
		s.logger.Info("policy removed from cache",
			zap.String("policy_id", policy.PolicyId),
		)
	}
}
