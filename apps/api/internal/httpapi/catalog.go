package httpapi

import (
	"slices"

	"edge.local/platform/apps/api/internal/commerce"
)

func catalogStaff(op operation) operation {
	return func(r *request) (any, error) {
		if !slices.Contains(r.principal.Roles, "catalog") {
			return nil, forbidden
		}
		return op(r)
	}
}

func (s *server) products(r *request) (any, error) {
	return rowPage(s, r, func(cursor string, limit int) ([]commerce.CatalogProduct, error) {
		return s.Commerce.ProductsPage(r.Context(), r.principal.ID, cursor, limit)
	}, func(row commerce.CatalogProduct) string { return row.ID })
}

func (s *server) product(r *request) (any, error) {
	item, err := s.Commerce.Product(r.Context(), r.principal.ID, r.PathValue("id"))
	if err == nil {
		r.w.Header().Set("ETag", revisionTag(item.Revision))
	}
	return item, err
}

func (s *server) productVersions(r *request) (any, error) {
	return rowPage(s, r, func(cursor string, limit int) ([]commerce.CatalogVersion, error) {
		return s.Commerce.VersionsPage(r.Context(), r.principal.ID, r.PathValue("id"), cursor, limit)
	}, func(row commerce.CatalogVersion) string { return row.Revision })
}

func (s *server) createProduct(r *request) (any, error) {
	var body commerce.ProductInput
	if err := decode(r, &body); err != nil {
		return nil, err
	}
	id, err := s.Commerce.CreateProduct(commerce.WithRequestID(r.Context(), r.requestID), r.principal.ID, r.Header.Get("Idempotency-Key"), body)
	return receipt(r, id, "draft"), err
}

func (s *server) createProductVersion(r *request) (any, error) {
	var body commerce.VersionInput
	if err := decode(r, &body); err != nil {
		return nil, err
	}
	revision, err := requiredRevision(r, commerce.ErrCatalogRevision)
	if err != nil {
		return nil, err
	}
	id, err := s.Commerce.CreateVersion(commerce.WithRequestID(r.Context(), r.requestID), r.principal.ID, r.Header.Get("Idempotency-Key"), r.PathValue("id"), revision, body)
	return receipt(r, id, "created"), err
}

func (s *server) publishProduct(r *request) (any, error) {
	var body commerce.PublicationInput
	if err := decode(r, &body); err != nil {
		return nil, err
	}
	revision, err := requiredRevision(r, commerce.ErrCatalogRevision)
	if err != nil {
		return nil, err
	}
	id, err := s.Commerce.PublishVersion(commerce.WithRequestID(r.Context(), r.requestID), r.principal.ID, r.Header.Get("Idempotency-Key"), r.PathValue("id"), revision, body)
	status := "published"
	if body.Action == "hide" {
		status = "hidden"
	}
	return receipt(r, id, status), err
}
