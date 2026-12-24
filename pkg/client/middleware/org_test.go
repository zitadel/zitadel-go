package middleware

import (
	"context"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"google.golang.org/grpc/metadata"

	"github.com/zitadel/zitadel-go/v3/pkg/client"
)

func TestSetOrgID_DoesNotMutateParentMetadata(t *testing.T) {
	t.Run("no existing metadata", func(t *testing.T) {
		ctx := SetOrgID(context.Background(), "org-1")
		md, ok := metadata.FromOutgoingContext(ctx)
		require.True(t, ok)
		assert.Equal(t, []string{"org-1"}, md.Get(client.OrgHeader))
	})

	t.Run("existing metadata without org header", func(t *testing.T) {
		parent := metadata.NewOutgoingContext(context.Background(), metadata.Pairs("x-custom", "val"))
		child := SetOrgID(parent, "org-1")

		childMD, ok := metadata.FromOutgoingContext(child)
		require.True(t, ok)
		assert.Equal(t, []string{"org-1"}, childMD.Get(client.OrgHeader))
		assert.Equal(t, []string{"val"}, childMD.Get("x-custom"))

		parentMD, ok := metadata.FromOutgoingContext(parent)
		require.True(t, ok)
		assert.Empty(t, parentMD.Get(client.OrgHeader))
		assert.Equal(t, []string{"val"}, parentMD.Get("x-custom"))
	})

	t.Run("existing metadata with org header", func(t *testing.T) {
		parent := metadata.NewOutgoingContext(context.Background(), metadata.Pairs(client.OrgHeader, "org-parent"))
		child := SetOrgID(parent, "org-child")

		childMD, ok := metadata.FromOutgoingContext(child)
		require.True(t, ok)
		assert.Equal(t, []string{"org-child"}, childMD.Get(client.OrgHeader))

		parentMD, ok := metadata.FromOutgoingContext(parent)
		require.True(t, ok)
		assert.Equal(t, []string{"org-parent"}, parentMD.Get(client.OrgHeader))
	})
}
