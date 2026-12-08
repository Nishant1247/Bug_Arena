package main

import (
	"bufio"
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"os/signal"
	"strings"
	"sync"
	"syscall"

	"github.com/bugarena/go-runner/internal/runner"
)

const (
	errCodeParseError     = -32700
	errCodeInvalidRequest = -32600
	errCodeMethodNotFound = -32601
	errCodeInvalidParams  = -32602
	errCodeInternalError  = -32603
)

type rpcRequest struct {
	JSONRPC string          `json:"jsonrpc"`
	ID      json.RawMessage `json:"id,omitempty"`
	Method  string          `json:"method"`
	Params  json.RawMessage `json:"params,omitempty"`
}

type rpcError struct {
	Code    int    `json:"code"`
	Message string `json:"message"`
}

type rpcResponse struct {
	JSONRPC string          `json:"jsonrpc"`
	ID      json.RawMessage `json:"id"`
	Result  any             `json:"result,omitempty"`
	Error   *rpcError       `json:"error,omitempty"`
}

type runTestsParallelParams struct {
	Jobs       []runner.TestJob `json:"jobs"`
	MaxWorkers int              `json:"max_workers"`
}

type probeRoutesParams struct {
	URLs       []string `json:"urls"`
	MaxWorkers int      `json:"max_workers"`
	MaxRPS     float64  `json:"max_rps"`
	Method     string   `json:"method,omitempty"`
	TimeoutMs  int64    `json:"timeout_ms,omitempty"`
}

type safeWriter struct {
	mu  sync.Mutex
	out io.Writer
}

func (w *safeWriter) writeResponse(resp rpcResponse) {
	if resp.ID == nil {
		resp.ID = json.RawMessage("null")
	}
	payload, err := json.Marshal(resp)
	if err != nil {
		fmt.Fprintf(os.Stderr, "go-runner: failed to marshal response: %v\n", err)
		return
	}
	w.mu.Lock()
	defer w.mu.Unlock()
	if _, err := w.out.Write(append(payload, '\n')); err != nil {
		fmt.Fprintf(os.Stderr, "go-runner: failed to write response: %v\n", err)
	}
}

func decodeParams(raw json.RawMessage, target any) error {
	trimmed := bytes.TrimSpace(raw)
	if len(trimmed) == 0 || bytes.Equal(trimmed, []byte("null")) {
		return nil
	}
	return json.Unmarshal(trimmed, target)
}

func dispatch(ctx context.Context, req rpcRequest) rpcResponse {
	if req.JSONRPC != "2.0" || strings.TrimSpace(req.Method) == "" {
		return rpcResponse{
			JSONRPC: "2.0",
			ID:      req.ID,
			Error: &rpcError{
				Code:    errCodeInvalidRequest,
				Message: "invalid JSON-RPC 2.0 request",
			},
		}
	}

	switch req.Method {
	case "health":
		return rpcResponse{
			JSONRPC: "2.0",
			ID:      req.ID,
			Result: map[string]any{
				"status":       "ok",
				"engine":       "go",
				"capabilities": []string{"run_tests_parallel", "probe_routes"},
			},
		}

	case "run_tests_parallel":
		var params runTestsParallelParams
		if err := decodeParams(req.Params, &params); err != nil {
			return rpcResponse{
				JSONRPC: "2.0",
				ID:      req.ID,
				Error: &rpcError{
					Code:    errCodeInvalidParams,
					Message: fmt.Sprintf("invalid params: %v", err),
				},
			}
		}
		results, err := runner.RunTestsParallel(ctx, params.Jobs, params.MaxWorkers)
		if err != nil && len(results) == 0 {
			return rpcResponse{
				JSONRPC: "2.0",
				ID:      req.ID,
				Error: &rpcError{
					Code:    errCodeInternalError,
					Message: err.Error(),
				},
			}
		}
		return rpcResponse{
			JSONRPC: "2.0",
			ID:      req.ID,
			Result: map[string]any{
				"results": results,
			},
		}

	case "probe_routes":
		var params probeRoutesParams
		if err := decodeParams(req.Params, &params); err != nil {
			return rpcResponse{
				JSONRPC: "2.0",
				ID:      req.ID,
				Error: &rpcError{
					Code:    errCodeInvalidParams,
					Message: fmt.Sprintf("invalid params: %v", err),
				},
			}
		}
		results, err := runner.ProbeRoutesWithOptions(
			ctx,
			params.URLs,
			params.MaxWorkers,
			params.MaxRPS,
			runner.ProbeOptions{
				Method:    params.Method,
				TimeoutMs: params.TimeoutMs,
			},
		)
		if err != nil && len(results) == 0 {
			code := errCodeInternalError
			if strings.Contains(err.Error(), "unsupported HTTP probe method") {
				code = errCodeInvalidParams
			}
			return rpcResponse{
				JSONRPC: "2.0",
				ID:      req.ID,
				Error: &rpcError{
					Code:    code,
					Message: err.Error(),
				},
			}
		}
		return rpcResponse{
			JSONRPC: "2.0",
			ID:      req.ID,
			Result: map[string]any{
				"results": results,
			},
		}

	default:
		return rpcResponse{
			JSONRPC: "2.0",
			ID:      req.ID,
			Error: &rpcError{
				Code:    errCodeMethodNotFound,
				Message: fmt.Sprintf("method not found: %s", req.Method),
			},
		}
	}
}

func main() {
	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer stop()

	reader := bufio.NewReader(os.Stdin)
	writer := &safeWriter{out: os.Stdout}
	var wg sync.WaitGroup

	for {
		line, err := reader.ReadBytes('\n')
		trimmed := bytes.TrimSpace(line)
		if len(trimmed) > 0 {
			var req rpcRequest
			if parseErr := json.Unmarshal(trimmed, &req); parseErr != nil {
				writer.writeResponse(rpcResponse{
					JSONRPC: "2.0",
					ID:      json.RawMessage("null"),
					Error: &rpcError{
						Code:    errCodeParseError,
						Message: fmt.Sprintf("parse error: %v", parseErr),
					},
				})
			} else {
				wg.Add(1)
				go func(r rpcRequest) {
					defer wg.Done()
					defer func() {
						if rec := recover(); rec != nil {
							fmt.Fprintf(os.Stderr, "go-runner: panic in %s: %v\n", r.Method, rec)
							if len(r.ID) > 0 {
								writer.writeResponse(rpcResponse{
									JSONRPC: "2.0",
									ID:      r.ID,
									Error: &rpcError{
										Code:    errCodeInternalError,
										Message: "internal panic",
									},
								})
							}
						}
					}()
					resp := dispatch(ctx, r)
					if len(r.ID) > 0 {
						writer.writeResponse(resp)
					}
				}(req)
			}
		}

		if err != nil {
			if !errors.Is(err, io.EOF) {
				fmt.Fprintf(os.Stderr, "go-runner: stdin read error: %v\n", err)
			}
			break
		}
	}

	wg.Wait()
}
