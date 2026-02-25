package metrics

import (
	"time"

	"github.com/prometheus/client_golang/prometheus"
)

type Metrics struct {
	RequestsTotal            *prometheus.CounterVec
	ApprovalsTotal           *prometheus.CounterVec
	ExecutionSeconds         *prometheus.HistogramVec
	PolicyEvalSeconds        prometheus.Histogram
	ActiveTokens             prometheus.Gauge
	DeniesTotal              *prometheus.CounterVec
	ApprovalLatencySeconds   *prometheus.HistogramVec
	RejectionsTotal          *prometheus.CounterVec
	RateLimitedTotal         *prometheus.CounterVec
	TrifectaEscalationsTotal *prometheus.CounterVec
	TrifectaSessionsActive   prometheus.Gauge
	BudgetConsumedUSD        prometheus.Gauge
	BudgetRemainingPercent   prometheus.Gauge
	BudgetExceededTotal      prometheus.Counter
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
		}, []string{"decision", "mode"}),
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
		RejectionsTotal: prometheus.NewCounterVec(prometheus.CounterOpts{
			Name: "gk_rejections_total",
			Help: "Total request rejections by reason.",
		}, []string{"reason"}),
		RateLimitedTotal: prometheus.NewCounterVec(prometheus.CounterOpts{
			Name: "gk_rate_limited_total",
			Help: "Total rate limited requests by scope.",
		}, []string{"scope"}),
		TrifectaEscalationsTotal: prometheus.NewCounterVec(prometheus.CounterOpts{
			Name: "gk_trifecta_escalations_total",
			Help: "Total trifecta escalations by tool family.",
		}, []string{"tool"}),
		TrifectaSessionsActive: prometheus.NewGauge(prometheus.GaugeOpts{
			Name: "gk_trifecta_sessions_active",
			Help: "Sessions with private_data+untrusted_content+exfiltration legs active.",
		}),
		ApprovalLatencySeconds: prometheus.NewHistogramVec(prometheus.HistogramOpts{
			Name:    "gk_approval_latency_seconds_bucket",
			Help:    "Approval latency by decision.",
			Buckets: prometheus.DefBuckets,
		}, []string{"decision"}),
		BudgetConsumedUSD: prometheus.NewGauge(prometheus.GaugeOpts{
			Name: "gk_budget_consumed_usd",
			Help: "Total budget consumed in USD.",
		}),
		BudgetRemainingPercent: prometheus.NewGauge(prometheus.GaugeOpts{
			Name: "gk_budget_remaining_percent",
			Help: "Budget remaining as percentage.",
		}),
		BudgetExceededTotal: prometheus.NewCounter(prometheus.CounterOpts{
			Name: "gk_budget_exceeded_total",
			Help: "Total budget exceeded events.",
		}),
	}

	reg.MustRegister(
		m.RequestsTotal,
		m.ApprovalsTotal,
		m.ExecutionSeconds,
		m.PolicyEvalSeconds,
		m.ActiveTokens,
		m.DeniesTotal,
		m.RejectionsTotal,
		m.RateLimitedTotal,
		m.TrifectaEscalationsTotal,
		m.TrifectaSessionsActive,
		m.ApprovalLatencySeconds,
		m.BudgetConsumedUSD,
		m.BudgetRemainingPercent,
		m.BudgetExceededTotal,
	)

	return m
}

func (m *Metrics) ObserveApprovalLatency(decision string, d time.Duration) {
	m.ApprovalLatencySeconds.WithLabelValues(decision).Observe(d.Seconds())
}
