package metrics

import (
	"time"

	"github.com/prometheus/client_golang/prometheus"
)

type Metrics struct {
	RequestsTotal          *prometheus.CounterVec
	ApprovalsTotal         *prometheus.CounterVec
	ExecutionSeconds       *prometheus.HistogramVec
	PolicyEvalSeconds      prometheus.Histogram
	ActiveTokens           prometheus.Gauge
	DeniesTotal            *prometheus.CounterVec
	ApprovalLatencySeconds *prometheus.HistogramVec
}

func New(reg *prometheus.Registry) *Metrics {
	m := &Metrics{
		RequestsTotal: prometheus.NewCounterVec(prometheus.CounterOpts{
			Name: "gk_requests_total",
			Help: "Total requests by tool, risk, decision.",
		}, []string{"tool", "risk", "decision"}),
		ApprovalsTotal: prometheus.NewCounterVec(prometheus.CounterOpts{
			Name: "gk_approvals_total",
			Help: "Total approval decisions.",
		}, []string{"decision"}),
		ExecutionSeconds: prometheus.NewHistogramVec(prometheus.HistogramOpts{
			Name:    "gk_execution_seconds_bucket",
			Help:    "Execution duration by tool and decision.",
			Buckets: prometheus.DefBuckets,
		}, []string{"tool", "decision"}),
		PolicyEvalSeconds: prometheus.NewHistogram(prometheus.HistogramOpts{
			Name:    "gk_policy_eval_seconds_bucket",
			Help:    "Policy evaluation duration.",
			Buckets: prometheus.DefBuckets,
		}),
		ActiveTokens: prometheus.NewGauge(prometheus.GaugeOpts{
			Name: "gk_active_tokens",
			Help: "Active tokens.",
		}),
		DeniesTotal: prometheus.NewCounterVec(prometheus.CounterOpts{
			Name: "gk_denies_total",
			Help: "Total denies by reason.",
		}, []string{"reason"}),
		ApprovalLatencySeconds: prometheus.NewHistogramVec(prometheus.HistogramOpts{
			Name:    "gk_approval_latency_seconds_bucket",
			Help:    "Approval latency by decision.",
			Buckets: prometheus.DefBuckets,
		}, []string{"decision"}),
	}

	reg.MustRegister(
		m.RequestsTotal,
		m.ApprovalsTotal,
		m.ExecutionSeconds,
		m.PolicyEvalSeconds,
		m.ActiveTokens,
		m.DeniesTotal,
		m.ApprovalLatencySeconds,
	)

	return m
}

func (m *Metrics) ObserveApprovalLatency(decision string, d time.Duration) {
	m.ApprovalLatencySeconds.WithLabelValues(decision).Observe(d.Seconds())
}
