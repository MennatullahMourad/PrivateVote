# Repository Workflow

Each task must be developed in a separate **branch** and merged into `main` through a **Pull Request (PR)** after review.

**Direct pushes to `main` are not allowed.**

## First-Time Setup

```bash
git clone https://github.com/MennatullahMourad/PrivateVote.git
cd PrivateVote
python -m venv .venv
.venv\Scripts\activate
pip install -r requirements.txt
```

If PowerShell displays a **"running scripts is disabled"** error, run the following command once:

```powershell
Set-ExecutionPolicy -Scope CurrentUser RemoteSigned
```

## Starting a New Task

Run these commands whenever you start working on a new task:

```bash
git checkout main
git pull
git checkout -b branch-name
```

Example:

```bash
git checkout -b crypto-classical
```

## After Completing Your Task

Before pushing your changes, make sure all tests pass:

```bash
python -m pytest -q
```

All tests must pass with **zero failures**.

Then stage, commit, and push your changes:

```bash
git add .
git commit -m "Short description of the changes"
git push -u origin branch-name
```

After pushing, open the repository on GitHub and click **Compare & pull request**.

Provide a clear description of the changes you made, then submit the Pull Request for review.

## Development Rules

1. **Preserve Existing Function Interfaces:** Do not change the names of existing functions, their parameters, or their return values. Other pages and components depend on these interfaces.

2. **Input Validation:** Invalid inputs (such as incorrect keys or empty text) must raise a `ValueError` with a clear and meaningful error message so the application can display it to the user.

3. **Security:** Never commit or push private keys, passwords, secrets, or `.env` files to the repository.

4. **Testing:** Run the test suite before submitting every Pull Request. Do not submit changes that introduce failing tests.
