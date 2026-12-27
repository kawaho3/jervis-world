"""F14 migration, scoped authorization and cross-worker replay."""

from openjarvis.server.batch3_f14_routes import ROUTE_PREFIX


def test_concurrent_http_contract(exercise_feature):
    exercise_feature(
        14,
        ROUTE_PREFIX,
        {"query_text": "term", "documents": [{"doc_id": "a", "text": "term"}]},
        {"query_text": "other"},
    )


def test_revision_includes_text_and_vector_but_not_document_order():
    from openjarvis.core.batch3.f14_hybrid_search import (
        HybridSearchCreateRequest,
        corpus_revision,
    )

    docs = [
        {"doc_id": "a", "text": "alpha", "embedding": [1.0, 0.0]},
        {"doc_id": "b", "text": "beta", "embedding": [0.0, 1.0]},
    ]

    def revision(items):
        return corpus_revision(
            "t", HybridSearchCreateRequest(query_text="alpha", documents=items)
        )

    start = revision(docs)
    assert revision(docs[::-1]) == start
    docs[0]["embedding"] = [0.5, 0.5]
    changed = revision(docs)
    assert changed != start
    docs[0]["text"] = "new"
    assert revision(docs) != changed
