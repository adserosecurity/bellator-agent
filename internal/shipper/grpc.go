package shipper

import (
	"context"
	"crypto/tls"
	"crypto/x509"
	"encoding/json"
	"fmt"
	"os"
	"sync"
	"time"

	"go.uber.org/zap"
	"google.golang.org/grpc"
	"google.golang.org/grpc/credentials"
	grpcinsecure "google.golang.org/grpc/credentials/insecure"
	"google.golang.org/grpc/metadata"

	"github.com/adserosecurity/bellator-agent/pkg/models"
	pb "github.com/adserosecurity/bellator-agent/pkg/proto/bellator/v1"
)

// GRPCShipper batches events and ships them to the ingestion-api over gRPC.
// It maintains a persistent connection with automatic reconnection.
type GRPCShipper struct {
	logger     *zap.Logger
	serverAddr string
	deviceID   string
	tenantID   string
	insecure   bool
	caCertPath string
	certPath   string
	keyPath    string
	batchSize  int
	interval   time.Duration

	conn   *grpc.ClientConn
	client pb.IngestionServiceClient
	connMu sync.Mutex

	// pending holds events waiting to be shipped in the next batch.
	pending []*models.Event
	mu      sync.Mutex

	// batchSeq is an incrementing counter for batch sequencing.
	batchSeq int64

	cancel context.CancelFunc
}

// NewGRPCShipper creates a new gRPC shipper.
func NewGRPCShipper(serverAddr, deviceID, tenantID string, insecureConn bool, caCertPath, certPath, keyPath string, batchSize int, interval time.Duration, logger *zap.Logger) *GRPCShipper {
	if batchSize <= 0 {
		batchSize = 100
	}
	if interval <= 0 {
		interval = 10 * time.Second
	}

	return &GRPCShipper{
		logger:     logger.Named("grpc_shipper"),
		serverAddr: serverAddr,
		deviceID:   deviceID,
		tenantID:   tenantID,
		insecure:   insecureConn,
		caCertPath: caCertPath,
		certPath:   certPath,
		keyPath:    keyPath,
		batchSize:  batchSize,
		interval:   interval,
	}
}

// Start establishes the gRPC connection and begins the batch shipping loop.
func (s *GRPCShipper) Start(ctx context.Context) error {
	ctx, s.cancel = context.WithCancel(ctx)

	if err := s.connect(ctx); err != nil {
		// Log but don't fail startup -- will retry in the shipping loop
		s.logger.Warn("initial gRPC connection failed, will retry", zap.Error(err))
	}

	go s.shipLoop(ctx)

	s.logger.Info("gRPC shipper started",
		zap.String("server", s.serverAddr),
		zap.Int("batch_size", s.batchSize),
		zap.Duration("interval", s.interval),
	)

	return nil
}

// Stop flushes any remaining events and closes the gRPC connection.
func (s *GRPCShipper) Stop() error {
	if s.cancel != nil {
		s.cancel()
	}

	// Final flush
	s.flush()

	s.connMu.Lock()
	defer s.connMu.Unlock()
	if s.conn != nil {
		return s.conn.Close()
	}
	return nil
}

// Enqueue adds an event to the pending batch. Thread-safe.
func (s *GRPCShipper) Enqueue(evt *models.Event) {
	s.mu.Lock()
	s.pending = append(s.pending, evt)
	shouldFlush := len(s.pending) >= s.batchSize
	s.mu.Unlock()

	if shouldFlush {
		s.flush()
	}
}

// connect establishes the gRPC connection to the ingestion-api.
func (s *GRPCShipper) connect(ctx context.Context) error {
	s.connMu.Lock()
	defer s.connMu.Unlock()

	if s.conn != nil {
		s.conn.Close()
		s.conn = nil
		s.client = nil
	}

	var opts []grpc.DialOption
	if s.insecure {
		opts = append(opts, grpc.WithTransportCredentials(grpcinsecure.NewCredentials()))
	} else {
		tlsCreds, err := s.buildTLSCredentials()
		if err != nil {
			return fmt.Errorf("build TLS credentials: %w", err)
		}
		opts = append(opts, grpc.WithTransportCredentials(tlsCreds))
	}

	conn, err := grpc.NewClient(s.serverAddr, opts...)
	if err != nil {
		return fmt.Errorf("grpc dial %s: %w", s.serverAddr, err)
	}

	s.conn = conn
	s.client = pb.NewIngestionServiceClient(conn)
	s.logger.Info("gRPC connection established", zap.String("server", s.serverAddr))
	return nil
}

// buildTLSCredentials constructs gRPC transport credentials from the configured
// certificate paths. It supports custom CA pinning and mutual TLS (mTLS).
func (s *GRPCShipper) buildTLSCredentials() (credentials.TransportCredentials, error) {
	tlsConfig := &tls.Config{
		MinVersion: tls.VersionTLS13,
	}

	// If a CA cert is provided, pin to that CA; otherwise use system cert pool.
	if s.caCertPath != "" {
		caCert, err := os.ReadFile(s.caCertPath)
		if err != nil {
			return nil, fmt.Errorf("read CA cert %s: %w", s.caCertPath, err)
		}
		certPool := x509.NewCertPool()
		if !certPool.AppendCertsFromPEM(caCert) {
			return nil, fmt.Errorf("failed to parse CA cert %s", s.caCertPath)
		}
		tlsConfig.RootCAs = certPool
	}

	// If client cert and key are provided, load them for mTLS.
	if s.certPath != "" && s.keyPath != "" {
		clientCert, err := tls.LoadX509KeyPair(s.certPath, s.keyPath)
		if err != nil {
			return nil, fmt.Errorf("load client cert/key (%s, %s): %w", s.certPath, s.keyPath, err)
		}
		tlsConfig.Certificates = []tls.Certificate{clientCert}
	}

	return credentials.NewTLS(tlsConfig), nil
}

// shipLoop periodically flushes pending events to the backend.
func (s *GRPCShipper) shipLoop(ctx context.Context) {
	ticker := time.NewTicker(s.interval)
	defer ticker.Stop()

	for {
		select {
		case <-ctx.Done():
			return
		case <-ticker.C:
			s.flush()
		}
	}
}

// flush ships all pending events as a batch.
func (s *GRPCShipper) flush() {
	s.mu.Lock()
	if len(s.pending) == 0 {
		s.mu.Unlock()
		return
	}
	batch := s.pending
	s.pending = nil
	s.mu.Unlock()

	s.batchSeq++
	seq := s.batchSeq

	if err := s.shipBatch(batch, seq); err != nil {
		s.logger.Error("ship batch failed, re-enqueueing events",
			zap.Int64("sequence", seq),
			zap.Int("events", len(batch)),
			zap.Error(err),
		)

		// Re-enqueue failed events at the front
		s.mu.Lock()
		s.pending = append(batch, s.pending...)
		// Cap the pending queue to prevent unbounded growth
		if len(s.pending) > s.batchSize*10 {
			dropped := len(s.pending) - s.batchSize*10
			s.pending = s.pending[dropped:]
			s.logger.Warn("dropping oldest events due to queue overflow", zap.Int("dropped", dropped))
		}
		s.mu.Unlock()

		// Try to reconnect
		if reconnErr := s.connect(context.Background()); reconnErr != nil {
			s.logger.Debug("reconnection attempt failed", zap.Error(reconnErr))
		}
	} else {
		s.logger.Debug("batch shipped",
			zap.Int64("sequence", seq),
			zap.Int("events", len(batch)),
		)
	}
}

// shipBatch sends a batch of events over the gRPC streaming connection.
func (s *GRPCShipper) shipBatch(events []*models.Event, seq int64) error {
	s.connMu.Lock()
	client := s.client
	s.connMu.Unlock()

	if client == nil {
		return fmt.Errorf("no gRPC connection available")
	}

	// Build the protobuf EventBatch
	pbEvents := make([]*pb.Event, 0, len(events))
	for _, evt := range events {
		payloadJSON, err := json.Marshal(evt.Payload)
		if err != nil {
			s.logger.Debug("marshal event payload failed", zap.Error(err))
			payloadJSON = []byte("{}")
		}

		pbEvents = append(pbEvents, &pb.Event{
			EventId:     evt.ID,
			EventType:   evt.Type,
			TimestampMs: evt.Timestamp.UnixMilli(),
			Payload:     payloadJSON,
			SessionId:   evt.SessionID,
			ToolName:    evt.ToolName,
		})
	}

	pbBatch := &pb.EventBatch{
		DeviceId:      s.deviceID,
		BatchSequence: seq,
		Events:        pbEvents,
	}

	// Create context with tenant-id metadata for dev-mode auth
	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
	defer cancel()

	if s.tenantID != "" {
		ctx = metadata.AppendToOutgoingContext(ctx, "tenant-id", s.tenantID)
	}

	// Open streaming RPC, send the batch, and close
	stream, err := client.ShipEvents(ctx)
	if err != nil {
		return fmt.Errorf("open ShipEvents stream: %w", err)
	}

	if err := stream.Send(pbBatch); err != nil {
		return fmt.Errorf("send batch: %w", err)
	}

	resp, err := stream.CloseAndRecv()
	if err != nil {
		return fmt.Errorf("close stream: %w", err)
	}

	if !resp.Success {
		return fmt.Errorf("server rejected batch (acked_sequence=%d)", resp.AckedSequence)
	}

	s.logger.Info("batch shipped successfully",
		zap.Int64("sequence", seq),
		zap.Int("events", len(events)),
		zap.Int64("acked_sequence", resp.AckedSequence),
	)

	return nil
}
