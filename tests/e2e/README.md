# End-user test cases (MT-01 … MT-16)

Test cases written from the end-user's perspective (see the final documentation, section "Testing").
The steps are scripted with Playwright so that the run is repeatable; results are in
`docs/end-user-test-results.json`. They are not part of `pytest` because they need a browser.

```bash
pip install playwright==1.49.1 && python -m playwright install chromium
APP_PASSWORD=Review-2026 uvicorn app.main:app --port 8099 &
python tests/e2e/end_user_tests.py http://localhost:8099 reviewer Review-2026 path/to/flask_shop.zip results.json
```
