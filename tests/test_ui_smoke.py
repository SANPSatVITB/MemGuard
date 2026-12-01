"""Smoke tests verifying the 3D WebGL UI routes and static assets serve cleanly."""

from fastapi.testclient import TestClient

from memguard.api.app import create_app
from memguard.config import Settings


def test_ui_html_and_static_assets_serve_cleanly(tmp_path) -> None:
    settings = Settings(
        data_dir=tmp_path,
        sqlite_path=tmp_path / "mem.db",
        chroma_dir=tmp_path / "chroma",
        archive_dir=tmp_path / "archive",
        use_mock_embedder=True,
    )
    with TestClient(create_app(settings=settings, seed_demo=True)) as client:
        res_html = client.get("/")
        assert res_html.status_code == 200
        assert "Stop poisoned <em>memories</em> before your agent learns them." in res_html.text
        assert '<canvas id="gl"' in res_html.text
        assert "/static/vendor/three.min.js" in res_html.text

        assert client.get("/static/styles.css").status_code == 200
        assert client.get("/static/app.js").status_code == 200
        assert client.get("/static/vendor/three.min.js").status_code == 200

        ov = client.get("/api/v1/overview")
        assert ov.status_code == 200
        assert ov.json()["metrics"]["documents_scanned"] >= 5
