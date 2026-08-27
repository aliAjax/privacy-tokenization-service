package repository

import (
	"context"
	"example.com/privacy-tokenization-service/internal/domain"
)

type TokenRepository interface {
	Put(context.Context, domain.TokenRecord) error
	Get(context.Context, string) (domain.TokenRecord, error)
	Revoke(context.Context, string) error
	FindDigest(context.Context, string) (domain.TokenRecord, error)
}
type PolicyRepository interface {
	Put(context.Context, domain.TokenPolicy) error
	Get(context.Context, string) (domain.TokenPolicy, error)
}
type JobRepository interface {
	Put(context.Context, domain.BatchJob) error
	Get(context.Context, string) (domain.BatchJob, error)
	Update(context.Context, domain.BatchJob) error
}
type RequestRepository interface {
	Put(context.Context, domain.DetokenizationRequest) error
	Get(context.Context, string) (domain.DetokenizationRequest, error)
}
