package metrics

import (
	"time"

	"github.com/prometheus/client_golang/prometheus"
)

type Metrics struct {
	RequestsTotal   *prometheus.CounterVec
	ResponseBytes   prometheus.Histogram
	DurationSeconds prometheus.Histogram
}

func New(reg *prometheus.Registry) *Metrics {
	m := &Metrics{
		RequestsTotal: prometheus.NewCounterVec(prometheus.CounterOpts{
			Name: "gk_egress_requests_total",
			Help: "Total egress fetch requests by result.",
		}, []string{"result"}),
		ResponseBytes: prometheus.NewHistogram(prometheus.HistogramOpts{
			Name:    "gk_egress_response_bytes_bucket",
			Help:    "Egress response size in bytes.",
			Buckets: prometheus.ExponentialBuckets(256, 4, 6),
		}),
		DurationSeconds: prometheus.NewHistogram(prometheus.HistogramOpts{
			Name:    "gk_egress_duration_seconds_bucket",
			Help:    "Egress request duration in seconds.",
			Buckets: prometheus.DefBuckets,
		}),
	}
	reg.MustRegister(m.RequestsTotal, m.ResponseBytes, m.DurationSeconds)
	return m
}

func (m *Metrics) Observe(result string, bytes int, d time.Duration) {
	m.RequestsTotal.WithLabelValues(result).Inc()
	m.ResponseBytes.Observe(float64(bytes))
	m.DurationSeconds.Observe(d.Seconds())
}
