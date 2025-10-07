# Contributing to OpenPII Vault

👋 Thank you for your interest in contributing!

OpenPII Vault is an open-source project designed to help teams build **privacy-first data pipelines**.  
We welcome pull requests, bug reports, feature suggestions, and documentation improvements.

---

## 🧰 Getting Started

1. **Fork** this repository and clone your fork.
2. Set up your environment:
   ```bash
   python -m venv .venv && source .venv/bin/activate
   pip install -e .[dev]
   ```
3. Run all tests to verify your setup:
   ```bash
   pytest -q
   ```

---

## 💡 Guidelines

### 🧱 Code Style
- Follow **PEP8** for Python code.
- Run the linter before committing:
  ```bash
  ruff check .
  black .
  ```
- Include docstrings and type hints for public functions.

### 🧪 Testing
- Add unit tests under `tests/`.
- Use **pytest** fixtures for reusable components.
- Verify full coverage for new functionality.

### 📄 Documentation
- Update `README.md` and `docs/` if you introduce new features or CLI changes.

### 🔒 Privacy & Compliance
- Never include **real PII** in examples, tests, or docs.
- Ensure new code maintains **tokenization and vault safety guarantees**.

---

## 🪶 Pull Requests

1. Create a new branch for your change:
   ```bash
   git checkout -b feature/my-feature
   ```
2. Commit descriptive messages:
   ```
   feat(vault): add KMS envelope encryption adapter
   fix(jsonpath): handle wildcard inside nested array
   ```
3. Push and open a pull request:
   - Include a short summary of your change.
   - Link related issues (if any).
   - Verify CI passes before requesting review.

---

## 🙏 Acknowledgment
By contributing, you agree that your contributions will be licensed under the [Apache 2.0 License](LICENSE).

Thank you for helping make data privacy by design accessible to everyone!

