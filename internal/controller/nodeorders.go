package controller

import (
	"context"

	corev1 "k8s.io/api/core/v1"
)

// NodeOrders hands an order that's just been written on a Node to the node's
// agent as well, through its API (internal/nodeorders). It's best effort, and
// changes nothing the controllers decide: they reason from the annotations,
// which the agent reads anyway. Nil hands nothing over.
type NodeOrders interface {
	Deliver(ctx context.Context, node *corev1.Node, kind, order string)
}

func deliver(ctx context.Context, orders NodeOrders, node *corev1.Node, kind, order string) {
	if orders != nil {
		orders.Deliver(ctx, node, kind, order)
	}
}
