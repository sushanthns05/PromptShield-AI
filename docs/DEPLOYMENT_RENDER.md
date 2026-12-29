# PromptShield AI — Render Backend Deployment Guide

This guide details the step-by-step procedure to deploy the PromptShield AI FastAPI backend to [Render](https://render.com).

---

## 1. Prerequisites
- A Render account (free tier available at [render.com](https://render.com)).
- Your PromptShield AI repository on GitHub: `https://github.com/sushanthns05/PromptShield-AI`.

---

## 2. Deployment Method A: 1-Click Render Blueprint (Recommended)

The repository includes a ready-to-use [`render.yaml`](../render.yaml) blueprint specification.

1. Log into your Render dashboard.
2. Click **New +** in the top navigation bar and select **Blueprint**.
3. Connect your GitHub repository `sushanthns05/PromptShield-AI`.
4. Render will automatically parse `render.yaml` and configure:
   - **Service Name**: `promptshield-ai-backend`
   - **Environment**: Python 3.11
   - **Build Command**: `pip install -r requirements.txt && python -m backend.app.ml.saved_model`
   - **Start Command**: `uvicorn backend.app.main:app --host 0.0.0.0 --port $PORT`
   - **Allowed Origins**: `https://pomptshieldai.web.app`, `https://pomptshieldai.firebaseapp.com`
5. Click **Apply**. Render will automatically build the container and deploy your live FastAPI instance.

---

## 3. Deployment Method B: Manual Web Service Setup

If you prefer to configure the Web Service manually:

1. In the Render Dashboard, click **New +** $\rightarrow$ **Web Service**.
2. Select **Build and deploy from a Git repository** $\rightarrow$ Connect `PromptShield-AI`.
3. Fill in the following deployment parameters:

| Field | Configuration Value |
|---|---|
| **Name** | `promptshield-ai-backend` (or your preferred name) |
| **Region** | Oregon (US West) or your closest region |
| **Branch** | `main` |
| **Root Directory** | *(leave empty - repository root)* |
| **Runtime** | `Python 3` |
| **Build Command** | `pip install -r requirements.txt && python -m backend.app.ml.saved_model` |
| **Start Command** | `uvicorn backend.app.main:app --host 0.0.0.0 --port $PORT` |
| **Instance Type** | Free |

4. In the **Environment Variables** section, add:

| Key | Value | Description |
|---|---|---|
| `PYTHON_VERSION` | `3.12.8` | Ensures compatible Python runtime (supports Python 3.11 and 3.12) |
| `PROMPTSHIELD_ALLOWED_ORIGINS` | `https://pomptshieldai.web.app,https://pomptshieldai.firebaseapp.com,http://localhost:3000` | Enables CORS for your Firebase frontend |
| `PROMPTSHIELD_DATASET_PATH` | `research/datasets/training/injection_train.csv` | Classifier training data. Keep this value, or remove the variable, so the live model matches the benchmark |
| `PROMPTSHIELD_API_KEYS` | JSON list of key hashes | Turns on authentication. Without it any caller can claim any role. See [AUTHENTICATION.md](AUTHENTICATION.md) |
| `PROMPTSHIELD_DATABASE_URL` | PostgreSQL address | Keeps audit events and approvals across restarts. See below |

5. Click **Create Web Service**.

---

### Updating the build command of an existing service

A service that was set up by hand keeps its own build command and does not read `render.yaml`. To save the trained models during the build:

1. Open the service in Render, then **Settings**, then **Build Command**.
2. Replace it with `pip install -r requirements.txt && python -m backend.app.ml.saved_model` and save.
3. Choose **Manual Deploy**, then **Deploy latest commit**, if Render does not start one itself.
4. `/health` should then show `"classifier_source": "saved"`.

Without this step the gateway still works, but trains at every start.

---

## 4. Verifying Backend Deployment

Once the build finishes and shows `Live`:

1. Copy your assigned Render service URL (e.g., `https://promptshield-ai-backend.onrender.com`).
2. Test the health endpoint in your browser or terminal:
   ```bash
   curl https://promptshield-ai-backend.onrender.com/health
   ```
   **Expected Response**:
   ```json
   {
     "status": "healthy",
     "classifier_status": "ready",
     "classifier_source": "saved",
     "environment": "development_prototype",
     "storage": "in_memory",
     "storage_status": "ready",
     "in_memory_storage": true,
     "recent_event_count": 0,
     "auth_mode": "development"
   }
   ```
3. Test OpenAPI documentation:
   Open `https://promptshield-ai-backend.onrender.com/docs` in your browser.

---

## 5. Connecting Firebase Frontend to Render Backend

The deployed dashboard uses `https://promptshield-ai-h8d2.onrender.com` by default. The address is set in `frontend/src/api.js`; to build for another backend, set `VITE_BACKEND_URL` when running the build.

To point one browser at a different backend, click the gear icon, enter the **Gateway URL**, choose **Test connection**, then **Save**.

A free Render service sleeps when idle. The first request can take over a minute, and the dashboard shows `CHECKING` meanwhile.

### Turning on sign-in

Deploy the current dashboard and backend first, then set `PROMPTSHIELD_API_KEYS` on Render. An older dashboard cannot send a key.

### Adding a database

Any PostgreSQL works. Free plans differ, so check the current terms first. As of December 2026:

- Render deletes a free database [14 days after it expires, which is 30 days after creation](https://render.com/docs/free).
- [Neon's free plan](https://neon.com/faqs/free-plan-limits-and-quotas) does not expire. It has 1 GB of storage and a monthly compute allowance. If that runs out, the database stops until the next month and the gateway answers `503`.

1. Create the database in a region close to the Render service.
2. Copy its connection string. It starts with `postgresql://` and should contain `sslmode=require`.
3. In Render, under **Environment**, add it as `PROMPTSHIELD_DATABASE_URL`. Add nothing around it, such as quotes or `psql`.
4. After the restart, `/health` should show `"storage": "postgresql"`.

If the address is wrong, the new deploy fails and Render keeps the previous version running. The log says what to correct.
