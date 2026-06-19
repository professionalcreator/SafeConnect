import os
import sys
from fastapi import FastAPI, Depends
from fastapi.staticfiles import StaticFiles
from fastapi.responses import FileResponse
from fastapi.middleware.cors import CORSMiddleware

BASE_DIR = os.path.dirname(os.path.abspath(__file__))
if BASE_DIR not in sys.path:
    sys.path.insert(0, BASE_DIR)

STATIC_DIR = os.path.join(BASE_DIR, "static")

# Database and Models initialization
from database import engine, Base
import models
Base.metadata.create_all(bind=engine)

# Router imports
from routes import auth, social, simulator, admin
from routes.message_routes import router as message_router

# Middleware imports
from middleware.gateway import GatewayMiddleware
from middleware.security import SecurityMiddleware

app = FastAPI(
    title="SafeConnect - Secure Social Network & Security Engine",
    description="A demonstration of secure coding, threat monitoring, and dynamic risk scoring.",
    version="1.0.0"
)

# 1. CORS Setup (for flexible API consumption if needed)
app.add_middleware(
    CORSMiddleware,
    allow_origins=["*"],
    allow_credentials=True,
    allow_methods=["*"],
    allow_headers=["*"],
)

# 2. Register Custom Security & Gateway Middlewares (order of execution: Security -> Gateway -> Routes)
app.add_middleware(SecurityMiddleware)
app.add_middleware(GatewayMiddleware)

# 3. Include API Routers
app.include_router(auth.router)
app.include_router(social.router)
app.include_router(message_router)
app.include_router(simulator.router)
app.include_router(admin.router)

# Ensure the static directories exist
os.makedirs(os.path.join(STATIC_DIR, "css"), exist_ok=True)
os.makedirs(os.path.join(STATIC_DIR, "js"), exist_ok=True)

# 4. Mount Static Directory
app.mount("/static", StaticFiles(directory=STATIC_DIR), name="static")

# 5. Serve Frontend SPA on Root
@app.get("/")
def serve_spa():
    return FileResponse(os.path.join(STATIC_DIR, "index.html"))

if __name__ == "__main__":
    import uvicorn
    uvicorn.run(app, host="0.0.0.0", port=8080, reload=True)
