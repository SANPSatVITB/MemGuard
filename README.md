# MemGuard — Agent Memory Poisoning & Context Integrity Scanner

**Aligned Standards:**
- OWASP Agentic Top 10 — **ASI06: Memory & Context Poisoning**
- OWASP LLM Top 10 — **LLM08: Vector and Embedding Weaknesses**

## Phase 1 Local Prototype Quickstart

```powershell
# Activate virtual environment
.\.venv\Scripts\Activate.ps1

# Start the 3D WebGL Security Console + FastAPI Backend
uvicorn memguard.api.app:app --host 127.0.0.1 --port 8000
```

Open **http://127.0.0.1:8000/** in your browser to use the interactive 3D hero and 8-tab Security Console, or **http://127.0.0.1:8000/docs** for the FastAPI OpenAPI reference.

### Running Tests & Evaluation

```powershell
# Run full pytest suite
pytest -v

# Run linter
ruff check src tests

# Generate Phase 1 evaluation report
python scripts/evaluate_phase1.py --output docs/phase1_evaluation_report.md
```

## Documentation & Planning

- [SPEC.md](SPEC.md) — System specification, architecture contracts, and boundaries
- [tasks/plan.md](tasks/plan.md) — 3-phase implementation roadmap
- [tasks/todo.md](tasks/todo.md) — Phase 1 task checklist
- [docs/phase1_evaluation_report.md](docs/phase1_evaluation_report.md) — Phase 1 evaluation metrics and limitations
