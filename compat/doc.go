// Package compat runs the real external-dns controller (webhook provider
// client, TXT registry, plan) against this webhook and a fake domaincrush
// API. It is a separate module so the webhook itself does not depend on
// external-dns and Kubernetes.
package compat
