"""Cloud entry point enforces the WebSocket limit before frame allocation."""
def test_cloud_launcher_uses_single_worker_and_small_websocket_frames(monkeypatch):
    import uvicorn
    from scripts import start_cloud_api
    captured = {}
    monkeypatch.setattr(start_cloud_api, 'configure_environment', lambda _env: 10000)
    monkeypatch.setattr(uvicorn, 'run', lambda *args, **kwargs: captured.update(kwargs))
    assert start_cloud_api.main() == 0
    assert captured['workers'] == 1
    assert captured['ws'] == 'websockets'
    assert captured['ws_max_size'] == 1024
