"""
VulnScan Configuration
"""
from pydantic_settings import BaseSettings
from typing import Optional, List
from pathlib import Path


class Settings(BaseSettings):
    """Application settings"""
    
    # API Settings
    API_HOST: str = "0.0.0.0"
    API_PORT: int = 8000
    DEBUG: bool = True
    
    # Scanner Settings
    MAX_FILE_SIZE_MB: int = 10
    SCAN_TIMEOUT_SECONDS: int = 300
    MAX_CRAWL_DEPTH: int = 3
    MAX_URLS_TO_CRAWL: int = 100
    
    # Vulnerability Database
    NVD_API_URL: str = "https://services.nvd.nist.gov/rest/json/cves/2.0"
    OSV_API_URL: str = "https://api.osv.dev/v1/query"
    
    # File Extensions to Scan
    SCANNABLE_EXTENSIONS: List[str] = [
        ".py", ".js", ".ts", ".jsx", ".tsx", 
        ".php", ".java", ".rb", ".go", ".cs"
    ]
    
    # Directories to Exclude
    EXCLUDED_DIRS: List[str] = [
        "node_modules", "venv", ".git", "__pycache__", 
        "dist", "build", ".next", "vendor", "target"
    ]
    
    # Report Output Directory
    REPORTS_DIR: Path = Path("./reports")
    
    class Config:
        env_file = ".env"
        case_sensitive = True


settings = Settings()

