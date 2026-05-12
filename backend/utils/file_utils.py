"""
File Utilities
Helper functions for file operations
"""
import os
import shutil
import zipfile
from pathlib import Path
from typing import List, Set


def scan_directory(
    root_path: Path,
    extensions: List[str],
    excluded_dirs: List[str]
) -> List[Path]:
    """
    Recursively scan a directory for files with specific extensions.
    
    Args:
        root_path: Root directory to scan
        extensions: List of file extensions to include (e.g., ['.py', '.js'])
        excluded_dirs: List of directory names to skip
        
    Returns:
        List of Path objects for matching files
    """
    matching_files = []
    excluded_set = set(excluded_dirs)
    
    for dirpath, dirnames, filenames in os.walk(root_path):
        # Remove excluded directories from walk
        dirnames[:] = [d for d in dirnames if d not in excluded_set and not d.startswith('.')]
        
        for filename in filenames:
            # Check extension
            if any(filename.endswith(ext) for ext in extensions):
                filepath = Path(dirpath) / filename
                
                # Skip very large files
                try:
                    if filepath.stat().st_size > 10 * 1024 * 1024:  # 10MB
                        continue
                except:
                    continue
                
                matching_files.append(filepath)
    
    return matching_files


def extract_zip(zip_path: Path, extract_to: Path) -> Path:
    """
    Extract a zip file to a directory.
    
    Args:
        zip_path: Path to the zip file
        extract_to: Directory to extract to
        
    Returns:
        Path to the extracted directory
    """
    extract_dir = extract_to / "extracted"
    extract_dir.mkdir(exist_ok=True)
    
    with zipfile.ZipFile(zip_path, 'r') as zip_ref:
        # Security: Check for path traversal attacks
        for member in zip_ref.namelist():
            member_path = extract_dir / member
            # Resolve to absolute path and check it's within extract_dir
            resolved = member_path.resolve()
            if not str(resolved).startswith(str(extract_dir.resolve())):
                raise ValueError(f"Attempted path traversal in zip: {member}")
        
        zip_ref.extractall(extract_dir)
    
    # If zip contains a single directory, return that
    contents = list(extract_dir.iterdir())
    if len(contents) == 1 and contents[0].is_dir():
        return contents[0]
    
    return extract_dir


def cleanup_temp_dir(temp_dir: Path):
    """
    Clean up a temporary directory.
    
    Args:
        temp_dir: Path to the temporary directory
    """
    try:
        if temp_dir.exists():
            shutil.rmtree(temp_dir)
    except Exception as e:
        print(f"Error cleaning up {temp_dir}: {e}")


def count_lines_of_code(file_path: Path) -> int:
    """
    Count lines of code in a file (excluding blank lines and comments).
    
    Args:
        file_path: Path to the file
        
    Returns:
        Number of lines of code
    """
    try:
        with open(file_path, 'r', encoding='utf-8', errors='ignore') as f:
            lines = f.readlines()
        
        loc = 0
        in_multiline_comment = False
        ext = file_path.suffix.lower()
        
        for line in lines:
            stripped = line.strip()
            
            # Skip empty lines
            if not stripped:
                continue
            
            # Handle Python
            if ext == '.py':
                if stripped.startswith('#'):
                    continue
                if stripped.startswith('"""') or stripped.startswith("'''"):
                    if stripped.count('"""') == 2 or stripped.count("'''") == 2:
                        continue  # Single line docstring
                    in_multiline_comment = not in_multiline_comment
                    continue
                if in_multiline_comment:
                    continue
            
            # Handle C-style languages
            elif ext in ['.js', '.ts', '.jsx', '.tsx', '.java', '.cs', '.go', '.php']:
                if stripped.startswith('//'):
                    continue
                if stripped.startswith('/*'):
                    in_multiline_comment = True
                    if '*/' in stripped:
                        in_multiline_comment = False
                    continue
                if in_multiline_comment:
                    if '*/' in stripped:
                        in_multiline_comment = False
                    continue
            
            loc += 1
        
        return loc
    except:
        return 0


def get_file_language(file_path: Path) -> str:
    """
    Determine the programming language of a file.
    
    Args:
        file_path: Path to the file
        
    Returns:
        Language name
    """
    ext_map = {
        '.py': 'Python',
        '.js': 'JavaScript',
        '.jsx': 'JavaScript (React)',
        '.ts': 'TypeScript',
        '.tsx': 'TypeScript (React)',
        '.java': 'Java',
        '.php': 'PHP',
        '.rb': 'Ruby',
        '.go': 'Go',
        '.cs': 'C#',
        '.cpp': 'C++',
        '.c': 'C',
        '.rs': 'Rust',
        '.swift': 'Swift',
        '.kt': 'Kotlin',
    }
    
    return ext_map.get(file_path.suffix.lower(), 'Unknown')


def is_binary_file(file_path: Path) -> bool:
    """
    Check if a file is binary.
    
    Args:
        file_path: Path to the file
        
    Returns:
        True if file appears to be binary
    """
    try:
        with open(file_path, 'rb') as f:
            chunk = f.read(8192)
        
        # Check for null bytes (common in binary files)
        if b'\x00' in chunk:
            return True
        
        # Check ratio of non-text characters
        text_chars = set(bytes(range(32, 127)) + b'\n\r\t\f\b')
        non_text = sum(1 for b in chunk if b not in text_chars)
        
        return non_text / len(chunk) > 0.30 if chunk else False
    except:
        return True


def get_git_info(project_path: Path) -> dict:
    """
    Get git repository information.
    
    Args:
        project_path: Path to the project
        
    Returns:
        Dictionary with git info
    """
    git_info = {
        'is_git_repo': False,
        'branch': None,
        'commit': None,
        'remote': None
    }
    
    try:
        import git
        repo = git.Repo(project_path, search_parent_directories=True)
        git_info['is_git_repo'] = True
        git_info['branch'] = repo.active_branch.name
        git_info['commit'] = repo.head.commit.hexsha[:8]
        
        if repo.remotes:
            git_info['remote'] = repo.remotes[0].url
    except:
        pass
    
    return git_info

