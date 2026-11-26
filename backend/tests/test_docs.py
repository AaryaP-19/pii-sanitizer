"""The auto-generated OpenAPI docs are reachable and describe every endpoint."""

EXPECTED_PATHS = {
    "/api/v1/sanitize/text": "post",
    "/api/v1/sanitize/file": "post",
    "/api/v1/audit/residual-risk": "post",
    "/api/v1/jobs/{job_id}": "get",
    "/api/v1/modules": "get",
    "/api/v1/audit-log": "get",
    "/api/v1/keys/rotate": "post",
}


def test_swagger_ui_is_served_at_docs(client):
    response = client.get("/docs")

    assert response.status_code == 200
    assert "text/html" in response.headers["content-type"]
    assert "swagger-ui" in response.text.lower()


def test_redoc_is_served(client):
    assert client.get("/redoc").status_code == 200


def test_openapi_schema_lists_every_endpoint(client):
    response = client.get("/openapi.json")
    assert response.status_code == 200

    schema = response.json()
    assert schema["info"]["title"] == "PII Sanitizer API"

    for path, method in EXPECTED_PATHS.items():
        assert path in schema["paths"], f"{path} missing from the OpenAPI schema"
        assert method in schema["paths"][path]


def test_endpoints_document_their_bearer_auth(client):
    schema = client.get("/openapi.json").json()

    for path, method in EXPECTED_PATHS.items():
        operation = schema["paths"][path][method]
        assert operation.get("security"), f"{method.upper()} {path} documents no auth"


def test_docs_do_not_require_a_key(client):
    """The docs themselves are public; the endpoints they describe are not."""
    assert client.get("/docs").status_code == 200
    assert client.get("/openapi.json").status_code == 200
    assert client.get("/api/v1/modules").status_code == 401


def test_health_is_public(client):
    response = client.get("/health")
    assert response.status_code == 200
    assert response.json()["status"] == "ok"
