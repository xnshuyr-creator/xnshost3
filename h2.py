import os, sys, subprocess, threading, time, secrets, uuid, shutil, json, zipfile, io
from pathlib import Path

for mod in ('flask', 'psutil', 'cryptography'):
    try:
        __import__(mod)
    except ImportError:
        subprocess.check_call([sys.executable, '-m', 'pip', 'install', mod])

import psutil
import socket, urllib.request, ipaddress
from flask import Flask, request, session, jsonify, send_from_directory, abort, render_template_string
from werkzeug.security import generate_password_hash, check_password_hash

ROOT = Path(__file__).resolve().parent / 'hosted_projects'
ROOT.mkdir(exist_ok=True)
STATE = ROOT.parent / '.xns_password'
PROJ_PASS_FILE = ROOT.parent / '.xns_proj_passwords.json'
LOGDIR = ROOT.parent / '.xns_logs'
LOGDIR.mkdir(exist_ok=True)

app = Flask(__name__)
app.secret_key = secrets.token_bytes(32)
app.config.update(
    MAX_CONTENT_LENGTH=256 * 1024 * 1024,
    SESSION_COOKIE_HTTPONLY=True,
    SESSION_COOKIE_SAMESITE='Lax'
)

TASKS = {}
LOCK = threading.RLock()

XNS_LOGO_SVG = '''<svg width="38" height="38" viewBox="0 0 64 64" fill="none" xmlns="http://www.w3.org/2000/svg">
  <defs>
    <linearGradient id="xnsGrad" x1="0" y1="0" x2="64" y2="64" gradientUnits="userSpaceOnUse">
      <stop offset="0%" stop-color="#34f5c5"/>
      <stop offset="55%" stop-color="#38bdf8"/>
      <stop offset="100%" stop-color="#a855f7"/>
    </linearGradient>
  </defs>
  <polygon points="32,3 57,17.5 57,46.5 32,61 7,46.5 7,17.5" fill="rgba(52,245,197,0.09)" stroke="url(#xnsGrad)" stroke-width="2.6"/>
  <polygon points="32,11 49,21 49,43 32,53 15,43 15,21" fill="none" stroke="rgba(255,255,255,0.14)" stroke-width="1"/>
  <path d="M22 22L42 42M42 22L22 42" stroke="url(#xnsGrad)" stroke-width="4.4" stroke-linecap="round"/>
  <circle cx="32" cy="32" r="3.5" fill="#ffffff"/>
</svg>'''

def load_proj_passwords():
    if PROJ_PASS_FILE.exists():
        try:
            return json.loads(PROJ_PASS_FILE.read_text(encoding='utf8'))
        except Exception:
            return {}
    return {}

def save_proj_passwords(data_dict):
    PROJ_PASS_FILE.write_text(json.dumps(data_dict, indent=2), encoding='utf8')
    try:
        os.chmod(PROJ_PASS_FILE, 0o600)
    except Exception:
        pass

def project_exists(p):
    if not p or p in ('.', '..') or not all(c.isalnum() or c in '-_' for c in p):
        return False
    base = (ROOT / p).resolve()
    return base.is_relative_to(ROOT.resolve()) and base.is_dir() and (p in load_proj_passwords())

def path(project, name=''):
    if not project or project in ('.', '..') or not all(c.isalnum() or c in '-_' for c in project):
        abort(400, 'Invalid project name')
    p = ROOT / project
    q = (p / name).resolve()
    if not q.is_relative_to(p.resolve()) or not p.resolve().is_relative_to(ROOT.resolve()):
        abort(400, 'Invalid path')
    return q


def sanitize_zip_folder_name(raw_name):
    stem = Path(raw_name.replace('\\', '/')).name
    if stem.lower().endswith('.zip'):
        stem = stem[:-4]
    clean = ''.join(c if (c.isalnum() or c in '-_. ') else '_' for c in stem).strip(' .')
    if not clean or clean in ('.', '..'):
        clean = 'zip_bundle_' + secrets.token_hex(3)
    return clean + '.zip'

def safe_extract_zip(p, file_storage):
    raw = file_storage.read()
    if not raw:
        abort(400, 'Empty ZIP file')
    try:
        zf = zipfile.ZipFile(io.BytesIO(raw))
    except zipfile.BadZipFile:
        abort(400, 'Invalid or corrupted ZIP archive')

    entries = [i for i in zf.infolist() if not i.is_dir()]
    if not entries:
        abort(400, 'ZIP archive contains no files')

    folder_name = sanitize_zip_folder_name(file_storage.filename or 'archive.zip')
    target_dir = path(p, folder_name)
    if target_dir.exists():
        shutil.rmtree(target_dir)
    target_dir.mkdir(parents=True, exist_ok=True)

    parts_list = [Path(i.filename.replace('\\', '/')).parts for i in entries]
    valid_parts = [pts for pts in parts_list if pts and not any(x.startswith('.') or x == '__MACOSX' for x in pts)]
    strip_root = False
    if len(valid_parts) >= 1 and len(valid_parts[0]) > 1:
        top = valid_parts[0][0]
        if all(len(pts) > 1 and pts[0] == top for pts in valid_parts):
            strip_root = True

    extracted = 0
    for info in entries:
        rel_str = info.filename.replace('\\', '/')
        pts = Path(rel_str).parts
        if not pts or any(x in ('', '.', '..') or x.startswith('.') or x == '__MACOSX' for x in pts):
            continue
        if strip_root:
            pts = pts[1:]
            if not pts:
                continue
        clean_rel = folder_name + '/' + '/'.join(pts)
        dest = path(p, clean_rel)
        dest.parent.mkdir(parents=True, exist_ok=True)
        with zf.open(info) as zsrc, open(dest, 'wb') as zout:
            shutil.copyfileobj(zsrc, zout)
        extracted += 1
    return extracted, folder_name



SYS_LIBS_MARKER = ROOT.parent / '.xns_syslibs_ok'
SYS_LIBS_CMD = (
    'apt-get update && apt-get install -y --no-install-recommends '
    'libpixman-1-0 libcairo2 libpango-1.0-0 libpangocairo-1.0-0 '
    'libjpeg62-turbo libgif7 librsvg2-2 ffmpeg'
)

def ensure_node_syslibs_bg():
    if os.name == 'nt' or SYS_LIBS_MARKER.exists():
        return
    if not shutil.which('apt-get'):
        return
    def _worker():
        try:
            r = subprocess.run(['/bin/sh', '-c', f'({SYS_LIBS_CMD}) && touch "{SYS_LIBS_MARKER}"'],
                               stdout=subprocess.PIPE, stderr=subprocess.STDOUT, timeout=300)
            if r.returncode == 0:
                print('[XNS-SYSTEM] Native Node/Canvas/FFmpeg libraries ready!')
        except Exception as ex:
            print('[XNS-SYSTEM] Syslibs check:', ex)
    threading.Thread(target=_worker, daemon=True).start()

def resolve_smart_shell(p, cmd, req_cwd=''):
    proj_root = path(p)
    resolved_cwd = ''
    if req_cwd:
        cand = path(p, req_cwd)
        if cand.is_dir():
            resolved_cwd = req_cwd

    low = cmd.strip().lower()
    zip_dirs = [d for d in sorted(proj_root.iterdir()) if d.is_dir() and not d.name.startswith('.')]
    parts = cmd.strip().split()

    if not resolved_cwd:
        if len(parts) >= 2 and parts[0].lower() in ('node', 'nodejs', 'python', 'python3', 'py', 'bash', 'sh'):
            target_arg = parts[1].strip("'\"")
            if not (proj_root / target_arg).exists():
                for zd in zip_dirs:
                    if (zd / target_arg).is_file():
                        resolved_cwd = zd.name
                        break
                    for sub in zd.iterdir():
                        if sub.is_dir() and (sub / target_arg).is_file():
                            resolved_cwd = f"{zd.name}/{sub.name}"
                            break
                    if resolved_cwd:
                        break

        if not resolved_cwd and parts and parts[0].lower() in ('npm', 'npx', 'yarn', 'pnpm'):
            if not (proj_root / 'package.json').is_file():
                for zd in zip_dirs:
                    if (zd / 'package.json').is_file():
                        resolved_cwd = zd.name
                        break
                    for sub in zd.iterdir():
                        if sub.is_dir() and (sub / 'package.json').is_file():
                            resolved_cwd = f"{zd.name}/{sub.name}"
                            break
                    if resolved_cwd:
                        break

        if not resolved_cwd and 'requirements.txt' in low and not (proj_root / 'requirements.txt').is_file():
            for zd in zip_dirs:
                if (zd / 'requirements.txt').is_file():
                    resolved_cwd = zd.name
                    break

    target_dir = path(p, resolved_cwd) if resolved_cwd else proj_root
    if parts and parts[0].lower() in ('npm', 'node', 'nodejs'):
        prefix_steps = []
        if os.name != 'nt' and not SYS_LIBS_MARKER.exists() and shutil.which('apt-get'):
            prefix_steps.append(f'({SYS_LIBS_CMD}) && touch "{SYS_LIBS_MARKER}"')
        if not low.startswith('npm install') and not low.startswith('npm i '):
            if (target_dir / 'package.json').is_file() and not (target_dir / 'node_modules').exists():
                prefix_steps.append('npm install --no-audit --no-fund')
        if prefix_steps:
            cmd = ' && '.join(prefix_steps) + f' && {cmd}'

    return resolved_cwd, cmd

def auto_install_dependencies(p, rel_folder=''):
    base = path(p, rel_folder) if rel_folder else path(p)
    if not base.is_dir():
        return None
    cmds = []
    search_dirs = [base] + [d for d in sorted(base.iterdir()) if d.is_dir() and not d.name.startswith('.')]
    for d in search_dirs:
        rel_sub = str(d.relative_to(base)).replace('\\', '/')
        prefix = f'cd "{rel_sub}" && ' if rel_sub != '.' else ''
        if (d / 'package.json').is_file():
            cmds.append(f'({prefix}npm install --no-audit --no-fund)')
        if (d / 'requirements.txt').is_file():
            cmds.append(f'({prefix}"{sys.executable}" -m pip install -r requirements.txt)')
    if not cmds:
        return None
    full_cmd = ' && '.join(cmds)
    args = ['cmd.exe', '/d', '/c', full_cmd] if os.name == 'nt' else ['/bin/sh', '-c', full_cmd]
    label = f'Auto-Install ({rel_folder or p})'
    return launch(p, label, args, cwd_rel=rel_folder)

def clear_project_files(p):
    base = path(p)
    if not base.exists():
        return 0
    count = 0
    for item in list(base.iterdir()):
        if item.name.startswith('.'):
            continue
        if item.is_dir():
            shutil.rmtree(item)
            count += 1
        elif item.is_file() or item.is_symlink():
            item.unlink()
            count += 1
    return count

IGNORED_DIRS = {
    'node_modules', '__pycache__', '.git', '.npm', '.cache',
    '.venv', 'venv', 'env', '.pytest_cache', '.mypy_cache', '.next', '.nuxt'
}

def iter_clean_project_files(base_dir):
    results = []
    if not base_dir.is_dir():
        return results
    for root, dirs, files in os.walk(base_dir, followlinks=False):
        dirs[:] = sorted(d for d in dirs if not d.startswith('.') and d not in IGNORED_DIRS)
        for fn in sorted(files):
            if fn.startswith('.') or fn.endswith('.pyc'):
                continue
            full = Path(root) / fn
            if full.is_symlink():
                continue
            try:
                sz = full.stat().st_size
                rel = str(full.relative_to(base_dir)).replace('\\', '/')
                results.append({'name': rel, 'size': sz})
            except OSError:
                continue
    return results

def list_project_files(p):
    base = path(p)
    base.mkdir(exist_ok=True)
    return iter_clean_project_files(base)

def data():
    return request.get_json(silent=True) or {}

def check_project_access(p):
    if not project_exists(p):
        unlocked = session.get('unlocked_projects', [])
        if p in unlocked:
            unlocked.remove(p)
            session['unlocked_projects'] = unlocked
        abort(404, 'Project does not exist or has been deleted by Admin')
    if p in session.get('unlocked_projects', []):
        if request.method not in ('GET', 'HEAD') and request.headers.get('X-CSRF') != session.get('csrf'):
            abort(403, 'Invalid session token, refresh page')
        return True
    abort(401, 'Project password required')

@app.before_request
def guard():
    public_endpoints = ('index', 'login', 'shared_project_page', 'shared_project_auth', 'ping')
    if request.endpoint in public_endpoints:
        return
    if request.endpoint and request.endpoint.startswith('proj_'):
        p = request.view_args.get('p')
        check_project_access(p)
        return
    if not session.get('auth'):
        abort(401, 'Admin login required')
    if request.method not in ('GET', 'HEAD') and request.headers.get('X-CSRF') != session.get('csrf'):
        abort(403, 'Invalid request token')

@app.errorhandler(Exception)
def error(e):
    return jsonify(error=str(e)), getattr(e, 'code', 500) or 500

@app.get('/ping')
def ping():
    return jsonify(status='alive', ts=int(time.time())), 200

# ================= PROCESS & INTERACTIVE STDIN ENGINE =================
def launch(p, n, cmd=None, cwd_rel=''):
    proj_root = path(p)
    if not proj_root.is_dir():
        abort(404, 'Project missing')
    work_dir = path(p, cwd_rel) if cwd_rel else proj_root
    if not work_dir.is_dir():
        work_dir = proj_root
    is_file_run = (cmd is None)
    if cmd is None:
        f = path(p, n)
        if not f.is_file():
            abort(404, 'File missing')
        work_dir = f.parent
        ext = f.suffix.lower()
        if ext not in ('.py', '.js', '.sh'):
            abort(400, 'Unsupported runtime')
        if ext == '.js':
            steps = []
            if os.name != 'nt' and not SYS_LIBS_MARKER.exists() and shutil.which('apt-get'):
                steps.append(f'({SYS_LIBS_CMD}) && touch "{SYS_LIBS_MARKER}"')
            if (work_dir / 'package.json').is_file() and not (work_dir / 'node_modules').exists():
                steps.append('npm install --no-audit --no-fund')
            if steps:
                steps.append(f'node "{f.name}"')
                sh_cmd = ' && '.join(steps)
                cmd = ['cmd.exe', '/d', '/c', sh_cmd] if os.name == 'nt' else ['/bin/sh', '-c', sh_cmd]
        elif ext == '.py' and (work_dir / 'requirements.txt').is_file() and not (work_dir / '.deps_ok').exists():
            sh_cmd = f'"{sys.executable}" -m pip install -r requirements.txt && touch .deps_ok && "{sys.executable}" -u "{f.name}"'
            cmd = ['cmd.exe', '/d', '/c', sh_cmd] if os.name == 'nt' else ['/bin/sh', '-c', sh_cmd]
        else:
            runtime = {'.py': [sys.executable, '-u'], '.js': ['node'], '.sh': ['bash']}[ext]
            cmd = runtime + [str(f)]
    tid = uuid.uuid4().hex
    log = LOGDIR / (tid + '.log')
    out = log.open('ab', buffering=0)
    proc = subprocess.Popen(
        cmd,
        cwd=work_dir,
        stdout=out,
        stderr=subprocess.STDOUT,
        stdin=subprocess.PIPE,
        bufsize=0,
        env={**os.environ, 'PYTHONUNBUFFERED': '1', 'FORCE_COLOR': '0'}
    )
    with LOCK:
        TASKS[tid] = dict(
            proc=proc, out=out, project=p, file=n, cmd=cmd,
            log=log, start=time.time(), is_file=is_file_run, cwd_rel=cwd_rel
        )
    return tid

def send_stdin(t, text):
    proc = t['proc']
    if proc.poll() is not None:
        abort(400, 'Process stopped/exited — click Restart or Run first before sending input')
    if not proc.stdin:
        abort(400, 'Process stdin is closed')
    try:
        payload = (text + '\n').encode('utf8')
        proc.stdin.write(payload)
        proc.stdin.flush()
        t['out'].write(f'> {text}\n'.encode('utf8'))
    except Exception as ex:
        abort(400, f'Failed to send input: {ex}')

def stop(t):
    proc = t['proc']
    if proc.poll() is None:
        try:
            parent = psutil.Process(proc.pid)
            children = parent.children(recursive=True)
            for x in children:
                x.terminate()
            parent.terminate()
            _, alive = psutil.wait_procs(children + [parent], timeout=2)
            for x in alive:
                x.kill()
        except psutil.NoSuchProcess:
            pass
    try:
        if t.get('out') and not t['out'].closed:
            t['out'].close()
    except Exception:
        pass

# ================= ADMIN ROUTES =================
@app.post('/login')
def login():
    if not STATE.exists() or not check_password_hash(STATE.read_text(), str(data().get('password', ''))):
        return jsonify(error='Wrong admin password'), 401
    unlocked = session.get('unlocked_projects', [])
    session.clear()
    session['auth'] = True
    session['unlocked_projects'] = unlocked
    session['csrf'] = secrets.token_hex(24)
    return jsonify(csrf=session['csrf'])

@app.get('/api/projects')
def projects():
    return jsonify(sorted(p.name for p in ROOT.iterdir() if p.is_dir() and not p.is_symlink()))

@app.post('/api/projects')
def create():
    d = data()
    name = str(d.get('name', '')).strip()
    pwd = str(d.get('password', '')).strip()
    if not pwd:
        abort(400, 'Project password is required')
    p = path(name)
    if p.exists():
        abort(400, 'Project already exists')
    p.mkdir(exist_ok=True)
    passwords = load_proj_passwords()
    passwords[name] = generate_password_hash(pwd)
    save_proj_passwords(passwords)
    return jsonify(ok=True)

@app.delete('/api/projects/<p>')
def delete_project(p):
    with LOCK:
        for tid, t in list(TASKS.items()):
            if t['project'] == p:
                stop(t)
                try:
                    t['log'].unlink(missing_ok=True)
                except Exception:
                    pass
                del TASKS[tid]
    target = path(p)
    if target.exists():
        shutil.rmtree(target)
    passwords = load_proj_passwords()
    if p in passwords:
        del passwords[p]
        save_proj_passwords(passwords)
    return jsonify(ok=True)

@app.route('/api/files/<p>', methods=['GET', 'POST', 'DELETE'])
def files(p):
    base = path(p)
    base.mkdir(exist_ok=True)
    if request.method == 'DELETE':
        clear_project_files(p)
        return jsonify(ok=True, files=[])
    if request.method == 'POST':
        saved_names = []
        for f in request.files.getlist('files'):
            if not f.filename:
                continue
            fname = Path(f.filename.replace('\\', '/')).name
            dest = path(p, fname)
            f.save(dest)
            saved_names.append(fname)
        if any(x in ('package.json', 'requirements.txt') for x in saved_names):
            auto_install_dependencies(p, '')
    return jsonify(list_project_files(p))

@app.post('/api/upload-zip/<p>')
def upload_zip(p):
    base = path(p)
    base.mkdir(exist_ok=True)
    zf = request.files.get('zipfile')
    if not zf or not zf.filename:
        abort(400, 'Select a .zip file first')
    extracted, folder_name = safe_extract_zip(p, zf)
    install_tid = auto_install_dependencies(p, folder_name)
    return jsonify(ok=True, extracted=extracted, folder=folder_name, install_tid=install_tid, files=list_project_files(p))

@app.route('/api/file/<p>/<path:n>', methods=['GET', 'POST', 'DELETE'])
def file(p, n):
    f = path(p, n)
    if request.method == 'POST':
        f.parent.mkdir(parents=True, exist_ok=True)
        f.write_text(data()['content'], encoding='utf8')
    elif request.method == 'DELETE':
        if f.is_dir():
            shutil.rmtree(f)
        elif f.exists() or f.is_symlink():
            f.unlink()
    else:
        return jsonify(content=f.read_text(encoding='utf8'))
    return jsonify(ok=True)

@app.get('/download/<p>/<path:n>')
def download(p, n):
    return send_from_directory(path(p), str(path(p, n).relative_to(path(p))), as_attachment=True)

@app.get('/hosted/<p>/<path:n>')
def hosted(p, n):
    r = send_from_directory(path(p), str(path(p, n).relative_to(path(p))))
    r.headers['Content-Security-Policy'] = "sandbox allow-scripts allow-forms; default-src * 'unsafe-inline' 'unsafe-eval' data: blob:;"
    return r

@app.post('/api/run')
def run():
    d = data()
    return jsonify(id=launch(d['project'], d['file']))

@app.post('/api/terminal')
def terminal():
    d = data()
    cmd = str(d.get('cmd', '')).strip()
    if not cmd:
        abort(400, 'Empty command')
    req_cwd = str(d.get('cwd', '')).strip()
    cwd_rel, final_cmd = resolve_smart_shell(d['project'], cmd, req_cwd)
    args = ['cmd.exe', '/d', '/c', final_cmd] if os.name == 'nt' else ['/bin/sh', '-c', final_cmd]
    prefix_lbl = f'[{cwd_rel}] ' if cwd_rel else ''
    return jsonify(id=launch(d['project'], f'{prefix_lbl}Terminal: {final_cmd}', args, cwd_rel=cwd_rel))

@app.post('/api/task/<tid>/input')
def task_input(tid):
    if tid not in TASKS:
        abort(404, 'Task not found')
    txt = str(data().get('input', ''))
    send_stdin(TASKS[tid], txt)
    return jsonify(ok=True)

@app.post('/api/task/<tid>/<action>')
def task(tid, action):
    if tid not in TASKS:
        abort(404, 'Task not found')
    t = TASKS[tid]
    stop(t)
    if action == 'restart':
        return jsonify(id=launch(t['project'], t['file'], None if t.get('is_file') else t['cmd'], t.get('cwd_rel', '')))
    if action == 'delete':
        with LOCK:
            try:
                t['log'].unlink(missing_ok=True)
            except Exception:
                pass
            TASKS.pop(tid, None)
    return jsonify(ok=True)

@app.delete('/api/tasks/<p>')
def clear_admin_tasks(p):
    with LOCK:
        for tid, t in list(TASKS.items()):
            if t['project'] == p:
                stop(t)
                try:
                    t['log'].unlink(missing_ok=True)
                except Exception:
                    pass
                TASKS.pop(tid, None)
    return jsonify(ok=True)

@app.get('/api/log/<tid>')
def logs(tid):
    if tid not in TASKS:
        abort(404, 'Log not found')
    t = TASKS[tid]
    with t['log'].open('rb') as f:
        f.seek(max(0, f.seek(0, 2) - 65536))
        return jsonify(
            log=f.read().decode('utf8', 'replace'),
            running=(t['proc'].poll() is None)
        )

@app.get('/api/status')
def status():
    rows = []
    now = time.time()
    for tid, t in list(TASKS.items()):
        proc = t['proc']
        code = proc.poll()
        mem = 0
        if code is None:
            try:
                mem = round(psutil.Process(proc.pid).memory_info().rss / 1048576, 1)
            except psutil.Error:
                pass
        rows.append(dict(
            id=tid, project=t['project'], file=t['file'], pid=proc.pid,
            running=(code is None),
            status='Running' if code is None else 'Exited ' + str(code),
            ram=mem, uptime=int(now - t['start']), is_file=bool(t.get('is_file'))
        ))
    return jsonify(
        cpu=psutil.cpu_percent(),
        ram=psutil.virtual_memory().percent,
        disk=psutil.disk_usage(str(ROOT)).percent,
        tasks=rows
    )

@app.get('/api/all_stats')
def all_stats():
    now = time.time()
    all_tasks = []
    for tid, t in list(TASKS.items()):
        proc = t['proc']
        code = proc.poll()
        mem = 0
        if code is None:
            try:
                mem = round(psutil.Process(proc.pid).memory_info().rss / 1048576, 1)
            except psutil.Error:
                pass
        all_tasks.append(dict(
            id=tid, project=t['project'], file=t['file'], pid=proc.pid,
            running=(code is None),
            status='Running' if code is None else 'Exited ' + str(code),
            ram=mem, uptime=int(now - t['start']),
            started_at=time.strftime('%Y-%m-%d %H:%M:%S', time.localtime(t['start'])),
            is_file=bool(t.get('is_file'))
        ))

    proj_list = []
    for p_dir in sorted(ROOT.iterdir()):
        if not p_dir.is_dir() or p_dir.is_symlink():
            continue
        pname = p_dir.name
        p_files = iter_clean_project_files(p_dir)
        p_tasks = [tk for tk in all_tasks if tk['project'] == pname]
        running_tasks = [tk for tk in p_tasks if tk['running']]
        total_ram = round(sum(tk['ram'] for tk in running_tasks), 1)
        proj_list.append(dict(
            name=pname,
            file_count=len(p_files),
            files=p_files,
            tasks=p_tasks,
            running_count=len(running_tasks),
            total_ram=total_ram
        ))

    return jsonify(
        cpu=psutil.cpu_percent(),
        ram=psutil.virtual_memory().percent,
        disk=psutil.disk_usage(str(ROOT)).percent,
        total_projects=len(proj_list),
        active_users=sum(1 for x in proj_list if x['running_count'] > 0),
        total_running=sum(x['running_count'] for x in proj_list),
        projects=proj_list
    )

# ================= ASSIGNED PROJECT CLIENT ROUTES (/p/<p>) =================
@app.get('/p/<p>')
def shared_project_page(p):
    if not project_exists(p):
        return render_template_string(REVOKED_HTML, logo=v12_logo()), 404
    if p in session.get('unlocked_projects', []) and session.get('v12_generations',{}).get(p,'')==v12_policy(p).get('generation',''):
        if not session.get('csrf'):
            session['csrf'] = secrets.token_hex(24)
        return render_template_string(CLIENT_PANEL_HTML, project=p, csrf=session['csrf'], logo=v12_logo())
    return render_template_string(SHARED_LOGIN_HTML, project=p, logo=v12_logo())

@app.post('/p/<p>/unlock')
def shared_project_auth(p):
    if not project_exists(p):
        return jsonify(error='Project not found or deleted'), 404
    pwd = str(data().get('password', ''))
    passwords = load_proj_passwords()
    hashed = passwords.get(p)
    if not hashed or not check_password_hash(hashed, pwd):
        return jsonify(error='Wrong project password'), 401
    unlocked = session.get('unlocked_projects', [])
    if p not in unlocked:
        unlocked.append(p)
    session['unlocked_projects'] = unlocked
    gens=dict(session.get('v12_generations',{})); gens[p]=v12_policy(p).get('generation',''); session['v12_generations']=gens
    if not session.get('csrf'):
        session['csrf'] = secrets.token_hex(24)
    return jsonify(ok=True, csrf=session['csrf'])

@app.post('/p/<p>/logout')
def proj_logout(p):
    unlocked = session.get('unlocked_projects', [])
    if p in unlocked:
        unlocked.remove(p)
        session['unlocked_projects'] = unlocked
    return jsonify(ok=True)

@app.route('/p/<p>/api/files', methods=['GET', 'POST', 'DELETE'])
def proj_files(p):
    base = path(p)
    base.mkdir(exist_ok=True)
    if request.method == 'DELETE':
        clear_project_files(p)
        return jsonify(ok=True, files=[])
    if request.method == 'POST':
        saved_names = []
        for f in request.files.getlist('files'):
            if not f.filename:
                continue
            fname = Path(f.filename.replace('\\', '/')).name
            dest = path(p, fname)
            f.save(dest)
            saved_names.append(fname)
        if any(x in ('package.json', 'requirements.txt') for x in saved_names):
            auto_install_dependencies(p, '')
    return jsonify(list_project_files(p))

@app.post('/p/<p>/api/upload-zip')
def proj_upload_zip(p):
    base = path(p)
    base.mkdir(exist_ok=True)
    zf = request.files.get('zipfile')
    if not zf or not zf.filename:
        abort(400, 'Select a .zip file first')
    extracted, folder_name = safe_extract_zip(p, zf)
    install_tid = auto_install_dependencies(p, folder_name)
    return jsonify(ok=True, extracted=extracted, folder=folder_name, install_tid=install_tid, files=list_project_files(p))

@app.route('/p/<p>/api/file/<path:n>', methods=['GET', 'POST', 'DELETE'])
def proj_file(p, n):
    f = path(p, n)
    if request.method == 'POST':
        f.parent.mkdir(parents=True, exist_ok=True)
        f.write_text(data()['content'], encoding='utf8')
    elif request.method == 'DELETE':
        if f.is_dir():
            shutil.rmtree(f)
        elif f.exists() or f.is_symlink():
            f.unlink()
    else:
        return jsonify(content=f.read_text(encoding='utf8'))
    return jsonify(ok=True)

@app.get('/p/<p>/download/<path:n>')
def proj_download(p, n):
    return send_from_directory(path(p), str(path(p, n).relative_to(path(p))), as_attachment=True)

@app.get('/p/<p>/hosted/<path:n>')
def proj_hosted(p, n):
    r = send_from_directory(path(p), str(path(p, n).relative_to(path(p))))
    r.headers['Content-Security-Policy'] = "sandbox allow-scripts allow-forms; default-src * 'unsafe-inline' 'unsafe-eval' data: blob:;"
    return r

@app.post('/p/<p>/api/run')
def proj_run(p):
    d = data()
    return jsonify(id=launch(p, d['file']))

@app.post('/p/<p>/api/terminal')
def proj_terminal(p):
    d = data()
    cmd = str(d.get('cmd', '')).strip()
    if not cmd:
        abort(400, 'Empty command')
    req_cwd = str(d.get('cwd', '')).strip()
    cwd_rel, final_cmd = resolve_smart_shell(p, cmd, req_cwd)
    args = ['cmd.exe', '/d', '/c', final_cmd] if os.name == 'nt' else ['/bin/sh', '-c', final_cmd]
    prefix_lbl = f'[{cwd_rel}] ' if cwd_rel else ''
    return jsonify(id=launch(p, f'{prefix_lbl}Terminal: {final_cmd}', args, cwd_rel=cwd_rel))

@app.post('/p/<p>/api/task/<tid>/input')
def proj_task_input(p, tid):
    if tid not in TASKS or TASKS[tid]['project'] != p:
        abort(404, 'Task not found')
    txt = str(data().get('input', ''))
    send_stdin(TASKS[tid], txt)
    return jsonify(ok=True)

@app.post('/p/<p>/api/task/<tid>/<action>')
def proj_task(p, tid, action):
    if tid not in TASKS or TASKS[tid]['project'] != p:
        abort(404, 'Task not found')
    t = TASKS[tid]
    stop(t)
    if action == 'restart':
        return jsonify(id=launch(t['project'], t['file'], None if t.get('is_file') else t['cmd'], t.get('cwd_rel', '')))
    if action == 'delete':
        with LOCK:
            try:
                t['log'].unlink(missing_ok=True)
            except Exception:
                pass
            TASKS.pop(tid, None)
    return jsonify(ok=True)

@app.delete('/p/<p>/api/tasks')
def proj_clear_tasks(p):
    with LOCK:
        for tid, t in list(TASKS.items()):
            if t['project'] == p:
                stop(t)
                try:
                    t['log'].unlink(missing_ok=True)
                except Exception:
                    pass
                TASKS.pop(tid, None)
    return jsonify(ok=True)

@app.get('/p/<p>/api/log/<tid>')
def proj_logs(p, tid):
    if tid not in TASKS or TASKS[tid]['project'] != p:
        abort(404, 'Log not found')
    t = TASKS[tid]
    with t['log'].open('rb') as f:
        f.seek(max(0, f.seek(0, 2) - 65536))
        return jsonify(
            log=f.read().decode('utf8', 'replace'),
            running=(t['proc'].poll() is None)
        )

@app.get('/p/<p>/api/status')
def proj_status(p):
    rows = []
    now = time.time()
    for tid, t in list(TASKS.items()):
        if t['project'] != p:
            continue
        proc = t['proc']
        code = proc.poll()
        mem = 0
        if code is None:
            try:
                mem = round(psutil.Process(proc.pid).memory_info().rss / 1048576, 1)
            except psutil.Error:
                pass
        rows.append(dict(
            id=tid, file=t['file'], pid=proc.pid,
            running=(code is None),
            status='Running' if code is None else 'Exited ' + str(code),
            ram=mem, uptime=int(now - t['start'])
        ))
    return jsonify(tasks=rows)

@app.get('/')
def index():
    return render_template_string(HTML, csrf=session.get('csrf', ''), logo=v12_logo())

# ================= NEXT-GEN ULTRA-GLASS UI (ZERO-LAG) =================
BASE_CSS = r'''
  :root{
    --bg:#03060e;
    --glass:linear-gradient(155deg, rgba(15,28,48,0.88), rgba(7,14,26,0.94));
    --glass-sub:rgba(5,11,21,0.82);
    --border:rgba(52,245,197,0.22);
    --border-bright:rgba(52,245,197,0.55);
    --accent:#34f5c5;
    --accent2:#38bdf8;
    --purple:#a855f7;
    --danger:#ff6b81;
    --warn:#fbbf24;
    --text:#f0f9ff;
    --muted:#8baac4;
  }
  *{box-sizing:border-box;-webkit-tap-highlight-color:transparent}
  html,body{
    margin:0;min-height:100vh;color:var(--text);
    font:14px/1.5 'Inter','Segoe UI',system-ui,-apple-system,sans-serif;
    background-color:#03060e;
    background-image:
      radial-gradient(circle at 12% 8%, rgba(56,189,248,0.18) 0%, transparent 42%),
      radial-gradient(circle at 88% 85%, rgba(52,245,197,0.15) 0%, transparent 45%),
      radial-gradient(circle at 50% 45%, rgba(168,85,247,0.11) 0%, transparent 55%);
    overflow-x:hidden;
    position:relative;
    -webkit-font-smoothing:antialiased;
    text-rendering:optimizeSpeed;
  }

  /* 120FPS Hardware-Accelerated Foggy XNS Watermark */
  .xns-fog-bg{
    position:fixed;inset:0;z-index:0;pointer-events:none;user-select:none;
    overflow:hidden;display:flex;flex-direction:column;justify-content:space-around;align-items:center;
    contain:strict;will-change:transform;transform:translate3d(0,0,0);
  }
  .xns-fog-row{
    white-space:nowrap;font-weight:900;letter-spacing:0.28em;
    font-size:clamp(68px, 16vw, 180px);line-height:1;
    color:rgba(180,235,255,0.03);
    text-shadow:0 0 32px rgba(52,245,197,0.08);
    transform:rotate(-8deg) translate3d(0,0,0);
  }
  .xns-fog-row.alt{
    color:rgba(168,85,247,0.026);
    text-shadow:0 0 36px rgba(168,85,247,0.08);
    transform:rotate(-8deg) translate3d(6%,0,0);
  }
  .xns-fog-mist{
    position:fixed;inset:0;z-index:0;pointer-events:none;
    background:radial-gradient(ellipse at 50% 45%, rgba(52,245,197,0.045) 0%, transparent 68%);
    contain:strict;transform:translate3d(0,0,0);
  }
  header, main, section, .grid, .box, .modal-bg, .xns-footer{position:relative;z-index:1}
  .modal-bg{z-index:999}

  .glass-card{
    background:var(--glass);
    border:1px solid var(--border);
    border-top-color:rgba(255,255,255,0.16);
    border-left-color:rgba(255,255,255,0.11);
    border-radius:18px;
    box-shadow:0 12px 28px rgba(0,0,0,0.45), inset 0 1px 0 rgba(255,255,255,0.10);
    contain:content;
  }

  header{
    margin:12px;padding:15px 20px;
    display:flex;flex-wrap:wrap;align-items:center;justify-content:space-between;gap:12px;
  }
  .brand{display:flex;align-items:center;gap:12px}
  .brand h1{
    margin:0;font-size:21px;letter-spacing:1.6px;font-weight:900;
    background:linear-gradient(90deg,#34f5c5,#38bdf8,#c084fc);
    -webkit-background-clip:text;-webkit-text-fill-color:transparent;
  }
  .brand .sub{font-size:11.5px;color:var(--muted);letter-spacing:0.4px;font-weight:600}
  .xns-crown{
    display:inline-flex;align-items:center;gap:5px;padding:3px 9px;border-radius:999px;
    font-size:10px;font-weight:800;letter-spacing:1.1px;text-transform:uppercase;
    background:linear-gradient(90deg,rgba(52,245,197,0.16),rgba(168,85,247,0.16));
    border:1px solid rgba(52,245,197,0.38);color:#9bfbe2;margin-left:6px;vertical-align:middle;
  }

  .meters{display:flex;flex-wrap:wrap;gap:8px;align-items:center}
  .meter{
    background:rgba(5,10,18,0.9);border:1px solid rgba(52,245,197,0.22);
    border-radius:12px;padding:6px 11px;min-width:82px;
  }
  .meter-top{display:flex;justify-content:space-between;font-size:11px;font-weight:700;color:#b8f9e6;margin-bottom:4px}
  .meter-bar{height:4px;border-radius:99px;background:rgba(255,255,255,0.08);overflow:hidden}
  .meter-fill{height:100%;border-radius:99px;background:linear-gradient(90deg,#34f5c5,#38bdf8);transition:width .25s linear}

  .pill{
    padding:6px 13px;border-radius:999px;font-size:12px;font-weight:700;
    background:rgba(52,245,197,0.12);border:1px solid rgba(52,245,197,0.32);color:#9bfbe2;
  }
  .fps-pill{
    padding:5px 10px;border-radius:999px;font-size:11px;font-weight:800;letter-spacing:0.5px;
    background:rgba(56,189,248,0.13);border:1px solid rgba(56,189,248,0.35);color:#7dd3fc;
    font-variant-numeric:tabular-nums;
  }
  .badge-live{
    display:inline-flex;align-items:center;gap:5px;padding:3px 9px;border-radius:99px;
    font-size:11px;font-weight:700;background:rgba(52,245,197,0.14);color:#34f5c5;border:1px solid rgba(52,245,197,0.35);
  }
  .badge-idle{
    display:inline-block;padding:3px 9px;border-radius:99px;
    font-size:11px;font-weight:600;background:rgba(255,255,255,0.06);color:var(--muted);
  }

  section{padding:16px;margin:12px}
  h2{
    margin:0 0 11px;font-size:11.5px;text-transform:uppercase;letter-spacing:1.3px;
    color:var(--accent);display:flex;align-items:center;gap:8px;font-weight:800;
  }
  h2::before{content:'';width:6px;height:6px;border-radius:50%;background:var(--accent);box-shadow:0 0 8px var(--accent)}

  input,textarea{
    font:inherit;background:var(--glass-sub);color:#f0f9ff;
    border:1px solid rgba(120,175,215,0.26);border-radius:12px;
    padding:10px 13px;margin:3px 0;outline:none;
  }
  input:focus,textarea:focus{border-color:var(--accent)}
  button{
    font:inherit;font-weight:600;font-size:12.5px;cursor:pointer;
    background:rgba(52,245,197,0.12);color:#85f7d7;
    border:1px solid rgba(52,245,197,0.32);border-radius:11px;
    padding:8px 13px;margin:2px;
    transition:transform .06s cubic-bezier(.2,.8,.2,1);
    will-change:transform;
  }
  button:active{transform:scale3d(0.96,0.96,1)}
  button.primary{
    background:linear-gradient(135deg,#34f5c5,#29b6f6);color:#031219;border:none;font-weight:700;
  }
  button.danger{
    background:rgba(255,107,129,0.14);color:#ff94a4;border-color:rgba(255,107,129,0.34);
  }
  button.share{
    background:rgba(56,189,248,0.14);color:#7dd3fc;border-color:rgba(56,189,248,0.36);
  }
  button.purple{
    background:rgba(168,85,247,0.16);color:#d8b4fe;border-color:rgba(168,85,247,0.4);
  }
  button.warn{
    background:rgba(251,191,36,0.14);color:#fde68a;border-color:rgba(251,191,36,0.38);
  }

  .term-wrap{
    background:#03070e;border:1px solid rgba(52,245,197,0.3);
    border-radius:14px;overflow:hidden;box-shadow:inset 0 2px 10px rgba(0,0,0,0.65);
  }
  .term-head{
    background:rgba(14,24,40,0.95);padding:8px 13px;
    border-bottom:1px solid rgba(255,255,255,0.08);
    display:flex;align-items:center;justify-content:space-between;gap:8px;
    font-size:11.5px;color:var(--muted);
  }
  .dots{display:flex;gap:5px}
  .dots i{width:9px;height:9px;border-radius:50%;display:inline-block}
  .term-wrap pre{
    margin:0;border:none;border-radius:0;background:transparent;
    height:245px;padding:13px;color:#d6eeff;
  }
  .stdin-bar{
    display:flex;align-items:center;gap:6px;padding:8px 10px;
    background:rgba(9,17,29,0.98);border-top:1px solid rgba(52,245,197,0.24);
  }
  .stdin-prompt{color:var(--accent);font-family:monospace;font-weight:800;font-size:14px;padding-left:4px}
  .stdin-bar input{
    flex:1;margin:0;border:none;background:transparent;padding:7px 8px;
    font-family:'JetBrains Mono','Fira Code',monospace;font-size:13px;color:#fff;
  }
  .stdin-bar input:focus{box-shadow:none}

  textarea,pre{
    width:100%;background:#03070e;border:1px solid rgba(120,175,215,0.22);
    border-radius:12px;padding:13px;white-space:pre-wrap;overflow:auto;
    font-family:'JetBrains Mono','Fira Code',monospace;font-size:12.5px;color:#cde6f7;
  }
  textarea{min-height:230px;margin-top:8px}
  [hidden]{display:none!important}

  .line{
    display:flex;flex-direction:column;align-items:stretch;gap:8px;
    background:rgba(8,15,28,0.78);
    border:1px solid rgba(255,255,255,0.08);
    border-radius:14px;padding:11px 13px;margin-top:8px;
    contain:layout style;
  }
  .line.active{border-color:var(--accent);background:rgba(13,29,46,0.94)}
  .line span{
    display:block;width:100%;overflow-wrap:anywhere;word-break:break-word;
    font-weight:600;font-size:13px;color:#e6f6ff;line-height:1.4;
  }
  .line-btns{display:flex;flex-wrap:wrap;gap:6px;align-items:center}
  .line-btns button{margin:0;padding:6px 11px;font-size:12px}

  .file-toolbar{
    display:flex;flex-wrap:wrap;align-items:center;justify-content:space-between;gap:8px;
    margin-top:10px;padding:8px 12px;border-radius:13px;
    background:rgba(7,14,26,0.76);border:1px solid rgba(130,225,255,0.16);
  }
  .file-toolbar-info{font-size:12px;color:var(--muted);font-weight:600}
  .file-toolbar-btns{display:flex;flex-wrap:wrap;gap:6px;align-items:center}
  .row-inputs{display:flex;flex-wrap:wrap;gap:8px;align-items:center}
  .row-inputs input{flex:1;min-width:130px}

  .zip-crumb{
    display:flex;align-items:center;justify-content:space-between;flex-wrap:wrap;gap:8px;
    margin-top:8px;padding:9px 13px;border-radius:13px;
    background:linear-gradient(135deg, rgba(56,189,248,0.18), rgba(168,85,247,0.16));
    border:1px solid rgba(56,189,248,0.4);
  }
  .zip-crumb-path{font-size:12.5px;font-weight:700;color:#bae6fd;display:flex;align-items:center;gap:6px}
  .line.zip-folder{
    background:linear-gradient(135deg, rgba(16,32,58,0.84), rgba(11,22,42,0.9));
    border-color:rgba(56,189,248,0.36);
  }
  .zip-tag{
    display:inline-block;padding:2px 8px;border-radius:99px;font-size:10.5px;font-weight:700;
    background:rgba(56,189,248,0.18);color:#7dd3fc;border:1px solid rgba(56,189,248,0.38);
    margin-left:6px;vertical-align:middle;
  }

  .xns-footer{
    text-align:center;padding:14px 12px 22px;font-size:11.5px;font-weight:700;
    letter-spacing:1.4px;text-transform:uppercase;color:rgba(155,251,226,0.55);
  }
  .xns-footer b{
    background:linear-gradient(90deg,#34f5c5,#38bdf8,#c084fc);
    -webkit-background-clip:text;-webkit-text-fill-color:transparent;
  }

  #toast{
    position:fixed;bottom:18px;right:18px;z-index:9999;
    padding:11px 16px;border-radius:12px;font-size:13px;font-weight:600;
    background:#0c1624;border:1px solid var(--accent);color:#fff;
    box-shadow:0 10px 25px rgba(0,0,0,0.6);
    transform:translate3d(0,80px,0);opacity:0;
    transition:transform .16s cubic-bezier(.2,.8,.2,1), opacity .16s linear;
    pointer-events:none;will-change:transform,opacity;
  }
  #toast.show{transform:translate3d(0,0,0);opacity:1}
'''

REVOKED_HTML = r'''<!doctype html>
<html lang="en"><head><meta charset="utf-8"><meta name="viewport" content="width=device-width,initial-scale=1">
<title>Project Unavailable // XNS HOST</title>
<style>''' + BASE_CSS + r'''
  body{display:flex;align-items:center;justify-content:center;padding:20px}
  .box{max-width:410px;width:100%;padding:32px 24px;text-align:center}
</style><style>
  :root{
    --bg:#03060e;
    --glass:linear-gradient(155deg, rgba(15,28,48,0.88), rgba(7,14,26,0.94));
    --glass-sub:rgba(5,11,21,0.82);
    --border:rgba(52,245,197,0.22);
    --border-bright:rgba(52,245,197,0.55);
    --accent:#34f5c5;
    --accent2:#38bdf8;
    --purple:#a855f7;
    --danger:#ff6b81;
    --warn:#fbbf24;
    --text:#f0f9ff;
    --muted:#8baac4;
  }
  *{box-sizing:border-box;-webkit-tap-highlight-color:transparent}
  html,body{
    margin:0;min-height:100vh;color:var(--text);
    font:14px/1.5 'Inter','Segoe UI',system-ui,-apple-system,sans-serif;
    background-color:#03060e;
    background-image:
      radial-gradient(circle at 12% 8%, rgba(56,189,248,0.18) 0%, transparent 42%),
      radial-gradient(circle at 88% 85%, rgba(52,245,197,0.15) 0%, transparent 45%),
      radial-gradient(circle at 50% 45%, rgba(168,85,247,0.11) 0%, transparent 55%);
    overflow-x:hidden;
    position:relative;
    -webkit-font-smoothing:antialiased;
    text-rendering:optimizeSpeed;
  }

  /* 120FPS Hardware-Accelerated Foggy XNS Watermark */
  .xns-fog-bg{
    position:fixed;inset:0;z-index:0;pointer-events:none;user-select:none;
    overflow:hidden;display:flex;flex-direction:column;justify-content:space-around;align-items:center;
    contain:strict;will-change:transform;transform:translate3d(0,0,0);
  }
  .xns-fog-row{
    white-space:nowrap;font-weight:900;letter-spacing:0.28em;
    font-size:clamp(68px, 16vw, 180px);line-height:1;
    color:rgba(180,235,255,0.03);
    text-shadow:0 0 32px rgba(52,245,197,0.08);
    transform:rotate(-8deg) translate3d(0,0,0);
  }
  .xns-fog-row.alt{
    color:rgba(168,85,247,0.026);
    text-shadow:0 0 36px rgba(168,85,247,0.08);
    transform:rotate(-8deg) translate3d(6%,0,0);
  }
  .xns-fog-mist{
    position:fixed;inset:0;z-index:0;pointer-events:none;
    background:radial-gradient(ellipse at 50% 45%, rgba(52,245,197,0.045) 0%, transparent 68%);
    contain:strict;transform:translate3d(0,0,0);
  }
  header, main, section, .grid, .box, .modal-bg, .xns-footer{position:relative;z-index:1}
  .modal-bg{z-index:999}

  .glass-card{
    background:var(--glass);
    border:1px solid var(--border);
    border-top-color:rgba(255,255,255,0.16);
    border-left-color:rgba(255,255,255,0.11);
    border-radius:18px;
    box-shadow:0 12px 28px rgba(0,0,0,0.45), inset 0 1px 0 rgba(255,255,255,0.10);
    contain:content;
  }

  header{
    margin:12px;padding:15px 20px;
    display:flex;flex-wrap:wrap;align-items:center;justify-content:space-between;gap:12px;
  }
  .brand{display:flex;align-items:center;gap:12px}
  .brand h1{
    margin:0;font-size:21px;letter-spacing:1.6px;font-weight:900;
    background:linear-gradient(90deg,#34f5c5,#38bdf8,#c084fc);
    -webkit-background-clip:text;-webkit-text-fill-color:transparent;
  }
  .brand .sub{font-size:11.5px;color:var(--muted);letter-spacing:0.4px;font-weight:600}
  .xns-crown{
    display:inline-flex;align-items:center;gap:5px;padding:3px 9px;border-radius:999px;
    font-size:10px;font-weight:800;letter-spacing:1.1px;text-transform:uppercase;
    background:linear-gradient(90deg,rgba(52,245,197,0.16),rgba(168,85,247,0.16));
    border:1px solid rgba(52,245,197,0.38);color:#9bfbe2;margin-left:6px;vertical-align:middle;
  }

  .meters{display:flex;flex-wrap:wrap;gap:8px;align-items:center}
  .meter{
    background:rgba(5,10,18,0.9);border:1px solid rgba(52,245,197,0.22);
    border-radius:12px;padding:6px 11px;min-width:82px;
  }
  .meter-top{display:flex;justify-content:space-between;font-size:11px;font-weight:700;color:#b8f9e6;margin-bottom:4px}
  .meter-bar{height:4px;border-radius:99px;background:rgba(255,255,255,0.08);overflow:hidden}
  .meter-fill{height:100%;border-radius:99px;background:linear-gradient(90deg,#34f5c5,#38bdf8);transition:width .25s linear}

  .pill{
    padding:6px 13px;border-radius:999px;font-size:12px;font-weight:700;
    background:rgba(52,245,197,0.12);border:1px solid rgba(52,245,197,0.32);color:#9bfbe2;
  }
  .fps-pill{
    padding:5px 10px;border-radius:999px;font-size:11px;font-weight:800;letter-spacing:0.5px;
    background:rgba(56,189,248,0.13);border:1px solid rgba(56,189,248,0.35);color:#7dd3fc;
    font-variant-numeric:tabular-nums;
  }
  .badge-live{
    display:inline-flex;align-items:center;gap:5px;padding:3px 9px;border-radius:99px;
    font-size:11px;font-weight:700;background:rgba(52,245,197,0.14);color:#34f5c5;border:1px solid rgba(52,245,197,0.35);
  }
  .badge-idle{
    display:inline-block;padding:3px 9px;border-radius:99px;
    font-size:11px;font-weight:600;background:rgba(255,255,255,0.06);color:var(--muted);
  }

  section{padding:16px;margin:12px}
  h2{
    margin:0 0 11px;font-size:11.5px;text-transform:uppercase;letter-spacing:1.3px;
    color:var(--accent);display:flex;align-items:center;gap:8px;font-weight:800;
  }
  h2::before{content:'';width:6px;height:6px;border-radius:50%;background:var(--accent);box-shadow:0 0 8px var(--accent)}

  input,textarea{
    font:inherit;background:var(--glass-sub);color:#f0f9ff;
    border:1px solid rgba(120,175,215,0.26);border-radius:12px;
    padding:10px 13px;margin:3px 0;outline:none;
  }
  input:focus,textarea:focus{border-color:var(--accent)}
  button{
    font:inherit;font-weight:600;font-size:12.5px;cursor:pointer;
    background:rgba(52,245,197,0.12);color:#85f7d7;
    border:1px solid rgba(52,245,197,0.32);border-radius:11px;
    padding:8px 13px;margin:2px;
    transition:transform .06s cubic-bezier(.2,.8,.2,1);
    will-change:transform;
  }
  button:active{transform:scale3d(0.96,0.96,1)}
  button.primary{
    background:linear-gradient(135deg,#34f5c5,#29b6f6);color:#031219;border:none;font-weight:700;
  }
  button.danger{
    background:rgba(255,107,129,0.14);color:#ff94a4;border-color:rgba(255,107,129,0.34);
  }
  button.share{
    background:rgba(56,189,248,0.14);color:#7dd3fc;border-color:rgba(56,189,248,0.36);
  }
  button.purple{
    background:rgba(168,85,247,0.16);color:#d8b4fe;border-color:rgba(168,85,247,0.4);
  }
  button.warn{
    background:rgba(251,191,36,0.14);color:#fde68a;border-color:rgba(251,191,36,0.38);
  }

  .term-wrap{
    background:#03070e;border:1px solid rgba(52,245,197,0.3);
    border-radius:14px;overflow:hidden;box-shadow:inset 0 2px 10px rgba(0,0,0,0.65);
  }
  .term-head{
    background:rgba(14,24,40,0.95);padding:8px 13px;
    border-bottom:1px solid rgba(255,255,255,0.08);
    display:flex;align-items:center;justify-content:space-between;gap:8px;
    font-size:11.5px;color:var(--muted);
  }
  .dots{display:flex;gap:5px}
  .dots i{width:9px;height:9px;border-radius:50%;display:inline-block}
  .term-wrap pre{
    margin:0;border:none;border-radius:0;background:transparent;
    height:245px;padding:13px;color:#d6eeff;
  }
  .stdin-bar{
    display:flex;align-items:center;gap:6px;padding:8px 10px;
    background:rgba(9,17,29,0.98);border-top:1px solid rgba(52,245,197,0.24);
  }
  .stdin-prompt{color:var(--accent);font-family:monospace;font-weight:800;font-size:14px;padding-left:4px}
  .stdin-bar input{
    flex:1;margin:0;border:none;background:transparent;padding:7px 8px;
    font-family:'JetBrains Mono','Fira Code',monospace;font-size:13px;color:#fff;
  }
  .stdin-bar input:focus{box-shadow:none}

  textarea,pre{
    width:100%;background:#03070e;border:1px solid rgba(120,175,215,0.22);
    border-radius:12px;padding:13px;white-space:pre-wrap;overflow:auto;
    font-family:'JetBrains Mono','Fira Code',monospace;font-size:12.5px;color:#cde6f7;
  }
  textarea{min-height:230px;margin-top:8px}
  [hidden]{display:none!important}

  .line{
    display:flex;flex-direction:column;align-items:stretch;gap:8px;
    background:rgba(8,15,28,0.78);
    border:1px solid rgba(255,255,255,0.08);
    border-radius:14px;padding:11px 13px;margin-top:8px;
    contain:layout style;
  }
  .line.active{border-color:var(--accent);background:rgba(13,29,46,0.94)}
  .line span{
    display:block;width:100%;overflow-wrap:anywhere;word-break:break-word;
    font-weight:600;font-size:13px;color:#e6f6ff;line-height:1.4;
  }
  .line-btns{display:flex;flex-wrap:wrap;gap:6px;align-items:center}
  .line-btns button{margin:0;padding:6px 11px;font-size:12px}

  .file-toolbar{
    display:flex;flex-wrap:wrap;align-items:center;justify-content:space-between;gap:8px;
    margin-top:10px;padding:8px 12px;border-radius:13px;
    background:rgba(7,14,26,0.76);border:1px solid rgba(130,225,255,0.16);
  }
  .file-toolbar-info{font-size:12px;color:var(--muted);font-weight:600}
  .file-toolbar-btns{display:flex;flex-wrap:wrap;gap:6px;align-items:center}
  .row-inputs{display:flex;flex-wrap:wrap;gap:8px;align-items:center}
  .row-inputs input{flex:1;min-width:130px}

  .zip-crumb{
    display:flex;align-items:center;justify-content:space-between;flex-wrap:wrap;gap:8px;
    margin-top:8px;padding:9px 13px;border-radius:13px;
    background:linear-gradient(135deg, rgba(56,189,248,0.18), rgba(168,85,247,0.16));
    border:1px solid rgba(56,189,248,0.4);
  }
  .zip-crumb-path{font-size:12.5px;font-weight:700;color:#bae6fd;display:flex;align-items:center;gap:6px}
  .line.zip-folder{
    background:linear-gradient(135deg, rgba(16,32,58,0.84), rgba(11,22,42,0.9));
    border-color:rgba(56,189,248,0.36);
  }
  .zip-tag{
    display:inline-block;padding:2px 8px;border-radius:99px;font-size:10.5px;font-weight:700;
    background:rgba(56,189,248,0.18);color:#7dd3fc;border:1px solid rgba(56,189,248,0.38);
    margin-left:6px;vertical-align:middle;
  }

  .xns-footer{
    text-align:center;padding:14px 12px 22px;font-size:11.5px;font-weight:700;
    letter-spacing:1.4px;text-transform:uppercase;color:rgba(155,251,226,0.55);
  }
  .xns-footer b{
    background:linear-gradient(90deg,#34f5c5,#38bdf8,#c084fc);
    -webkit-background-clip:text;-webkit-text-fill-color:transparent;
  }

  #toast{
    position:fixed;bottom:18px;right:18px;z-index:9999;
    padding:11px 16px;border-radius:12px;font-size:13px;font-weight:600;
    background:#0c1624;border:1px solid var(--accent);color:#fff;
    box-shadow:0 10px 25px rgba(0,0,0,0.6);
    transform:translate3d(0,80px,0);opacity:0;
    transition:transform .16s cubic-bezier(.2,.8,.2,1), opacity .16s linear;
    pointer-events:none;will-change:transform,opacity;
  }
  #toast.show{transform:translate3d(0,0,0);opacity:1}

/* XNS Liquid Glass — static optics, compositor-driven motion */
:root{--bg:#080b13;--glass:linear-gradient(145deg,#d9eaff25,#8fa8d00a 48%,#c7e0ff14);--glass-sub:#101724a8;--border:#d7e8ff30;--accent:#b8d8ff;--muted:#a5b4ca;--text:#f5f8ff}
html,body{background:#080b13;color:var(--text);font-family:-apple-system,BlinkMacSystemFont,"Segoe UI",system-ui,sans-serif;letter-spacing:.05px}
body{background-image:radial-gradient(ellipse at 12% 8%,#304b75 0%,transparent 48%),radial-gradient(ellipse at 88% 55%,#263c52 0%,transparent 52%),radial-gradient(ellipse at 30% 100%,#322b49,transparent 55%);background-attachment:fixed}
.xns-fog-bg{opacity:.55;will-change:auto;transform:none}.xns-fog-row{color:#dceaff0b;text-shadow:none}.xns-fog-mist{display:none}
.glass-card{border-radius:28px;border:1px solid #dceaff35;border-top-color:#f4f9ff70;background:var(--glass);box-shadow:inset 0 1px 1px #ffffff35,inset 0 -1px 2px #ffffff12,0 14px 36px #0005;contain:none;backdrop-filter:blur(14px) saturate(145%);-webkit-backdrop-filter:blur(14px) saturate(145%)}
header.glass-card{padding:18px 22px}.brand h1{background:linear-gradient(100deg,#fff,#a9caff);-webkit-background-clip:text;font-weight:750;letter-spacing:.5px}.brand .sub{overflow-wrap:anywhere}.brand{min-width:0}.brand>div{min-width:0}
section{padding:20px}h2{color:#d8e8ff;letter-spacing:.8px}h2::before{background:#b8d8ff;box-shadow:none}
button,button.primary,button.share,button.purple,button.warn,button.danger{position:relative;border-radius:999px;border:1px solid #e0edff40;border-top-color:#ffffff70;background:linear-gradient(150deg,#e2efff30,#a6c3ed10);color:#f0f6ff;box-shadow:inset 0 1px 2px #ffffff30,0 3px 9px #0003;min-height:36px;padding:9px 15px;will-change:auto;transition:transform .48s cubic-bezier(.18,1.5,.32,1);touch-action:manipulation;overflow:hidden;isolation:isolate}
button.primary{background:linear-gradient(150deg,#dcecff,#8cafe0);color:#13243c;border-color:#e8f4ff}button.danger{color:#ffb3c1;background:linear-gradient(145deg,#ff78952a,#ff789509)}button.warn{color:#ffe1a0}button.purple{color:#e0ceff}button.share{color:#c5e5ff}
button:active{transform:scale(1.06,.89);transition-duration:.09s}button:disabled{opacity:.45;cursor:not-allowed}button:focus-visible{outline:2px solid #b8d8ff;outline-offset:3px}
button.xns-held{will-change:transform;transition:none}button.xns-held:after{content:'';position:absolute;inset:0;pointer-events:none;background:radial-gradient(circle at var(--lx,50%) var(--ly,30%),#ffffff55,transparent 65%);z-index:-1}
input,textarea{border-radius:16px;background:#0b13228c;border-color:#d5e7ff30;color:#f5f8ff;min-width:0}input:focus,textarea:focus{border-color:#b8d8ff}input[type=file]{max-width:100%}input::file-selector-button{border:0;border-radius:999px;padding:7px 12px;background:#c5d9f32b;color:#fff}
.line,.file-toolbar,.meter,.stat-box,.user-card,.zip-crumb{background:linear-gradient(145deg,#d5e8ff13,#10182770)!important;border-color:#dceaff25!important;border-radius:19px;box-shadow:inset 0 1px 0 #ffffff18;min-width:0}.line.active{border-color:#a8caff!important}.meter-fill{background:linear-gradient(90deg,#81aaff,#d9eaff)}.meter-top{color:#dceaff}.pill,.fps-pill,.xns-crown{background:#c9dfff14;border-color:#dceaff35;color:#dceaff}.term-wrap{border-radius:21px;border-color:#dceaff30}.term-head,.stdin-bar{background:#182337}.modal-bg{background:#050912b8!important}.modal-card,.modal-wide{background:linear-gradient(145deg,#33445eeb,#121c2bed)!important}.xns-footer{color:#a9bbd0}#toast{border-radius:22px;background:#25354a;border-color:#cce2ff66}
@media(max-width:600px){header,section{margin:9px;padding:15px}button{min-height:40px}.glass-card{border-radius:23px;backdrop-filter:blur(8px);-webkit-backdrop-filter:blur(8px)}.row-inputs>*{max-width:100%}.share-box{flex-wrap:wrap}.meters{max-width:100%}}
html.xns-lite .glass-card{backdrop-filter:none;-webkit-backdrop-filter:none;background:linear-gradient(145deg,#29384e,#141d2c)}
@media(prefers-reduced-motion:reduce){button,#toast,.meter-fill{transition:none!important}button:active{transform:none}}
/* Fluid performance: static optical glass, compositor-only touch motion */
body{background-attachment:scroll}
.xns-fog-bg{display:none}
.glass-card,html.xns-lite .glass-card{backdrop-filter:none!important;-webkit-backdrop-filter:none!important;background:linear-gradient(145deg,#dceaff20,#91b4df09 48%,#10182755)!important;box-shadow:inset 0 1px 1px #ffffff55,inset 0 -1px 1px #ffffff15,0 6px 18px #0003}
button.xns-held:after{display:none!important}
button{transition:transform calc(.34s / var(--speed,1)) cubic-bezier(.18,1.45,.35,1);touch-action:manipulation}
button.xns-held{transition:none!important;will-change:transform}
button:active{transform:scale(1.06,.92)}
@media(prefers-reduced-motion:reduce){button{transition:none!important}button:active{transform:none}}



  main{display:grid;grid-template-columns:360px 1fr;align-items:start}
  @media(max-width:880px){main{display:block}}
  #auth{max-width:420px;margin:70px auto;text-align:center;padding:32px 26px}
  #auth input,#auth button{width:100%;margin-top:10px}

  .modal-bg{
    position:fixed;inset:0;background:rgba(2,5,11,0.85);
    display:flex;align-items:center;justify-content:center;z-index:999;padding:12px;overflow-y:auto;
  }
  .modal-card{max-width:460px;width:100%;padding:22px;margin:auto}
  .modal-wide{max-width:880px;width:100%;padding:22px;margin:auto;max-height:92vh;overflow-y:auto}
  .share-box{display:flex;gap:8px;margin:14px 0}
  .share-box input{flex:1;font-size:13px;color:#34f5c5}

  .stat-grid{display:grid;grid-template-columns:repeat(auto-fit,minmax(130px,1fr));gap:10px;margin-bottom:16px}
  .stat-box{
    background:rgba(6,12,22,0.88);border:1px solid rgba(52,245,197,0.22);
    border-radius:14px;padding:12px 14px;text-align:center;
  }
  .stat-box .num{font-size:20px;font-weight:800;color:#34f5c5}
  .stat-box .lbl{font-size:11px;color:var(--muted);text-transform:uppercase;letter-spacing:0.8px}

  .user-card{
    background:rgba(7,13,24,0.88);border:1px solid rgba(120,175,215,0.2);
    border-radius:14px;padding:14px;margin-bottom:12px;
  }
  .user-head{display:flex;flex-wrap:wrap;align-items:center;justify-content:space-between;gap:8px;margin-bottom:8px}
  .user-title{font-size:16px;font-weight:700;color:#fff;display:flex;align-items:center;gap:8px}

/* Modal-only frosted backdrop: no blur during normal scrolling. */
.modal-bg:not([hidden]){background:rgba(5,9,18,.65)!important;-webkit-backdrop-filter:blur(12px)!important;backdrop-filter:blur(12px)!important;overscroll-behavior:contain;}
.modal-bg > .glass-card{background:linear-gradient(145deg,#34445c,#182335 65%,#101a2a)!important;box-shadow:inset 0 1px 1px #ffffff55,0 20px 60px #0008!important;border-color:#dceaff55!important;}
.modal-bg .share-box input{min-width:0;width:0;flex:1;}
@supports not ((backdrop-filter:blur(1px)) or (-webkit-backdrop-filter:blur(1px))){.modal-bg:not([hidden]){background:rgba(5,9,18,.94)!important;}}


/* V4: sapphire optical glass, legible type and modal-only blur */
:root{--text:#f5f8ff;--muted:#b6c5dd;--accent:#8bcaff;--accent2:#a9baff}
body{background-color:#080e1b;background-image:radial-gradient(ellipse at 8% 0%,#294c78,transparent 55%),radial-gradient(ellipse at 100% 65%,#30294f,transparent 52%);font-size:14px;line-height:1.6}
.glass-card,html.xns-lite .glass-card{background:linear-gradient(145deg,#b8d7ff24,#819bd012 48%,#111b2d88)!important;border-color:#b9d5ff42;border-top-color:#e5f1ff80}
.brand h1{font-size:24px;letter-spacing:-.6px;font-weight:750}.brand .sub{font-size:11px;letter-spacing:.2px;color:#b6c5dd;font-weight:500}
h2{font-size:13px;letter-spacing:.45px;color:#e3edff;font-weight:700}h2::before{background:#91c8ff}
button,button.primary,button.share,button.purple,button.warn,button.danger{font-size:13px;font-weight:650;min-height:40px}button.primary{background:linear-gradient(145deg,#e6f4ff,#91baff);color:#10233e}button.danger{color:#ffc1cd}button.share{color:#c9e6ff}button.warn{color:#ffe1a0}
input,textarea{font-size:16px;color:#f4f8ff;background:#0b1426d9;border-color:#a9c9ff45}input::placeholder,textarea::placeholder{color:#a5b5ce;opacity:1}
.line span{font-size:14px;color:#edf4ff}.file-toolbar-info,.term-head,.stat-box .lbl{color:#c2cfe4}.meter-top{font-size:12px;gap:8px}.meter-fill{background:linear-gradient(90deg,#77b7ff,#c0d9ff)}.stat-box .num{color:#a9d5ff}.badge-live{color:#9af2cb}.xns-footer{color:#aabbd5}
.modal-bg:not([hidden]){background:#070d1ab0!important;backdrop-filter:blur(14px)!important;-webkit-backdrop-filter:blur(14px)!important;z-index:9999}
.modal-bg>.glass-card{background:linear-gradient(145deg,#354b6b,#1c2b43 55%,#111c30)!important;border-color:#d1e4ff75!important;color:#f6f9ff;box-shadow:inset 0 1px 1px #ffffff66,0 18px 45px #0009!important}
.modal-bg p{color:#d0ddf1!important;font-size:14px}.modal-bg h2{font-size:15px;color:#fff}.modal-bg .share-box{flex-wrap:nowrap}.modal-bg .share-box input{color:#b5e0ff;font-size:13px}.modal-bg .share-box button{flex-shrink:0}
body:has(.modal-bg:not([hidden])){overflow:hidden}
@supports not ((backdrop-filter:blur(1px)) or (-webkit-backdrop-filter:blur(1px))){.modal-bg:not([hidden]){background:#070d1af5!important}}
@media(max-width:600px){.brand h1{font-size:21px}section{padding:16px}.modal-card,.modal-wide{padding:18px;max-height:88dvh;overflow:auto}.line-btns button{min-height:38px}.row-inputs input{width:100%}}


:root{--base:#061611;--glow:#205747;--edge:#a0f5cf;--surface:#16382e;--accent:var(--edge);--muted:#b7cfc7;--opacity:.59;--blur:14px;--speed:1;--elastic:.75;color-scheme:dark}
body{background:radial-gradient(ellipse at 10% 0%,var(--glow),transparent 58%),var(--base);padding-bottom:100px;font-size:14px} .glass-card,html.xns-lite .glass-card{background:linear-gradient(145deg,#ffffff16,transparent 48%),color-mix(in srgb,var(--surface) calc(var(--opacity)*100%),transparent)!important;border-color:color-mix(in srgb,var(--edge) 35%,transparent);border-top-color:#ffffff85;box-shadow:inset 0 1px 2px #ffffff65,inset 1px 0 1px #ffffff25,inset 0 -2px 2px #ffffff14,0 8px 22px #0004}
.brand h1{background:linear-gradient(100deg,#fff,var(--edge));background-clip:text;-webkit-background-clip:text}.brand .sub,.file-toolbar-info,.term-head,.stat-box .lbl{color:var(--muted)} h2{color:#e9f7f0}h2::before{background:var(--edge)}.line,.file-toolbar,.meter,.stat-box,.user-card,.zip-crumb{background:linear-gradient(145deg,#ffffff12,#00000025)!important;border-color:#ffffff20!important}.line.active{border-color:var(--edge)!important}.meter-fill{background:linear-gradient(90deg,var(--glow),var(--edge))}.meter-top,.stat-box .num,.pill,.fps-pill,.xns-crown{color:var(--edge)}.pill,.fps-pill,.xns-crown{background:#ffffff0d;border-color:#ffffff30}button.primary{background:linear-gradient(145deg,#f1fff8,var(--edge));color:#09251b;border-color:#ffffffa0}button,button.share,button.purple{background:linear-gradient(155deg,#ffffff29,#ffffff08);color:#edf9f5;border-color:#ffffff40;border-top-color:#ffffff88}button.danger{color:#ffc0cb}button.warn{color:#ffe2a8}input,textarea{background:#0005;border-color:#ffffff30}input:focus,textarea:focus{border-color:var(--edge);outline:1px solid var(--edge)}.term-head,.stdin-bar{background:var(--surface)}.term-wrap pre{color:#b5f5ce}.modal-bg:not([hidden]){backdrop-filter:blur(var(--blur))!important;-webkit-backdrop-filter:blur(var(--blur))!important;background:#000a!important}.modal-bg>.glass-card{background:linear-gradient(145deg,var(--surface),var(--base))!important;border-color:var(--edge)!important}.modal-bg .share-box input{color:var(--edge)}
#v5island{position:sticky;top:8px;z-index:10;margin:10px auto;width:max-content;max-width:94%;background:#050a08;border:1px solid #ffffff30;border-radius:40px;padding:9px 18px;color:#e9fff5;box-shadow:0 4px 15px #0005;cursor:pointer}#v5island span{color:var(--edge)}#v5nav{position:fixed;z-index:30;bottom: max(12px,env(safe-area-inset-bottom));left:50%;transform:translateX(-50%);width:min(94%,520px);display:flex;padding:5px;border-radius:40px;background:var(--surface);border:1px solid #ffffff60;box-shadow:inset 0 1px 2px #ffffff55,0 8px 24px #0008}#v5nav button{flex:1;min-width:0;z-index:1;background:none;border:0;box-shadow:none;margin:0;padding:10px 2px;font-size:11px}#v5bubble{position:absolute;left:5px;top:5px;bottom:5px;width:calc((100% - 10px)/5);border-radius:40px;background:linear-gradient(145deg,#ffffff45,#ffffff12);border:1px solid #ffffff70;pointer-events:none;transition:transform .4s cubic-bezier(.2,1.4,.3,1)}.v5setting{display:flex;align-items:center;justify-content:space-between;gap:12px;margin:12px 0}.v5setting input[type=range]{width:45%;accent-color:var(--edge);padding:0}.v5setting input[type=checkbox]{appearance:none;width:48px;height:27px;border-radius:30px;position:relative;background:#ffffff20;padding:0;flex:none}.v5setting input[type=checkbox]:before{content:'';position:absolute;top:3px;left:3px;width:19px;height:19px;border-radius:50%;background:white;transition:transform .3s cubic-bezier(.2,1.5,.3,1)}.v5setting input:checked{background:var(--glow)}.v5setting input:checked:before{transform:translateX(21px)}#v5themes{display:grid;grid-template-columns:repeat(2,1fr);gap:6px}#v5themes button{border:1px solid #ffffff55}.xns-lite .glass-card{box-shadow:inset 0 1px 1px #ffffff50!important}.xns-lite .modal-bg{backdrop-filter:none!important;-webkit-backdrop-filter:none!important;background:#000e!important}#v5settings .modal-card{max-height:88dvh;overflow:auto}.meter{flex:1;min-width:85px}.meters{flex:1}.v5skeleton{height:12px;border-radius:12px;background:#ffffff20;margin:10px 0;animation:v5pulse .65s alternate infinite}@keyframes v5pulse{to{opacity:.35}}@media(prefers-reduced-motion:reduce){#v5bubble,.v5setting input:before{transition:none}.v5skeleton{animation:none}}

/* V6 responsive layout: no animation or theme changes */
html{width:100%;overflow-x:hidden}body{width:100%;max-width:1600px;margin-inline:auto;padding-bottom:calc(100px + env(safe-area-inset-bottom));}main{grid-template-columns:minmax(280px,360px) minmax(0,1fr)}main>div,section,header,.brand,.brand>div,.meters,.row-inputs,.line,.term-wrap,.stdin-bar,.share-box{min-width:0}header{flex-wrap:wrap;gap:16px}.brand{flex:1 1 280px}.brand svg{flex-shrink:0}.meters{flex:0 1 auto;max-width:100%}.meter{min-width:0}.row-inputs input,.stdin-bar input{min-width:0;max-width:100%}input,textarea,select,pre{max-width:100%}pre{overflow-wrap:anywhere}#v5island{display:block;margin-inline:auto;white-space:normal}#auth{width:calc(100% - 24px)}.modal-card,.modal-wide{min-width:0;max-height:88dvh;overflow:auto}.v5setting{flex-wrap:wrap;gap:8px}.v5setting input{min-width:0;max-width:100%}#v5nav{max-width:calc(100% - 20px)}
@media(max-width:880px){main{display:block}header{display:flex;flex-direction:column;align-items:stretch}.brand{flex:none;width:100%}.meters{display:grid;grid-template-columns:repeat(3,minmax(0,1fr));width:100%;max-width:none;gap:8px}.meter{width:100%;padding:8px 9px}.meters .fps-pill{text-align:center;align-self:center}.meters #btnAllStats{grid-column:span 2;margin:0;white-space:normal}.brand h1{font-size:clamp(19px,5vw,25px);line-height:1.3}.brand .sub{overflow-wrap:anywhere}.xns-crown{margin-left:4px;font-size:9px}.row-inputs{gap:8px}.row-inputs input:not([type=hidden]){flex:1 1 100%;width:100%;min-width:0}.row-inputs button{flex:1 1 auto}.file-toolbar-btns{max-width:100%}.line-btns button{flex:0 1 auto}.stat-grid{grid-template-columns:repeat(2,minmax(0,1fr))}section,header{margin:10px;padding:14px}#v5nav button{font-size:clamp(9px,2.8vw,12px);padding-inline:1px}.stdin-bar{flex-wrap:wrap}.stdin-bar input{flex:1 1 120px}.modal-bg{padding:10px}.modal-card,.modal-wide{padding:16px}}
@media(max-width:350px){.brand{gap:7px}.brand h1{font-size:18px}.xns-crown{display:inline-block;margin-left:0}.meter-top{font-size:10px;gap:3px}.meter{padding:7px}.line-btns button{flex:1 1 40%}.share-box{flex-wrap:wrap!important}.modal-bg .share-box input{flex:1 1 100%;width:100%}.stat-grid{grid-template-columns:1fr}}


/* V7 responsive safety and productivity */
html{scroll-padding-top:64px;scroll-padding-bottom:90px} body{padding-bottom:90px} main,main>div,section,header,.brand,.brand>div,.meters,.line,.line-btns,.row-inputs,.file-toolbar,.file-toolbar-btns,.modal-card,.modal-wide,.share-box,.term-wrap,.stdin-bar{min-width:0;max-width:100%} button,input,textarea,select{min-width:0;max-width:100%} button{white-space:normal;overflow-wrap:anywhere;line-height:1.25} input[type=file]{width:100%;min-width:0} .line-btns,.file-toolbar-btns,.share-box,.zip-crumb{flex-wrap:wrap} .line span,.zip-crumb-path,.modal-card p,.modal-wide h2{overflow-wrap:anywhere} .modal-bg{overflow:auto;overscroll-behavior:contain} .modal-card,.modal-wide{width:min(100%,760px);max-height:85dvh;overflow:auto} .modal-card>div,.modal-wide>div{min-width:0} #v5nav{width:min(calc(100% - 20px),520px)} #v5nav button{min-width:0;overflow:hidden} #v5island{max-width:calc(100% - 24px);overflow-wrap:anywhere} .v7tools{display:flex;gap:8px;flex-wrap:wrap;margin:10px 0} .v7tools input{flex:1 1 150px;width:100%} .v7tools button{flex:0 1 auto} .v7summary{display:grid;grid-template-columns:repeat(3,minmax(0,1fr));gap:8px;margin:12px 0} .v7summary div{padding:10px;border:1px solid #ffffff25;border-radius:15px;background:#ffffff08} .v7summary small{display:block;color:var(--muted);font-size:11px} .v7summary b{font-size:19px;color:var(--edge)} .v7filtered{display:none!important} .v7compact .line{padding:8px;gap:5px} .v7compact .line-btns button{padding:6px 9px} #v7history{padding-left:18px;overflow-wrap:anywhere} #v7history li{margin:8px 0;color:var(--text)}
@media(max-width:600px){main>div{width:100%} header,section{margin:8px;padding:12px;max-width:calc(100% - 16px)} .brand>svg{flex:none;width:32px} .brand h1{overflow-wrap:anywhere} .row-inputs>button,.file-toolbar-btns>button,.line-btns>button{flex:1 1 calc(50% - 8px);margin:0;min-height:42px} .file-toolbar-btns{width:100%} .row-inputs input{flex-basis:100%} .share-box input{flex:1 1 100%;width:100%} .share-box button{flex:1} .stdin-bar input{flex:1 1 100%;width:100%} .stdin-bar button{flex:1} .modal-card,.modal-wide{padding:12px} .modal-card>div,.modal-wide>div{flex-wrap:wrap} .v5setting{flex-wrap:wrap} .v5setting input[type=range]{width:100%} #v5themes{grid-template-columns:repeat(2,minmax(0,1fr))} #v5nav button{font-size:10px;padding:10px 0} .v7tools button{flex:1 1 40%} .meter-top{font-size:10px;gap:2px} .meter{min-width:0;padding:7px 5px} button.xns-held{transform-origin:center} }
@media(max-width:350px){.v7summary div{padding:7px}.v7summary small{font-size:10px} #v5nav button{font-size:9px} .xns-crown{white-space:normal} .line-btns>button{flex-basis:calc(50% - 8px)}}


#v8settings{margin-top:18px}#v8settings details{border:1px solid #ffffff25;border-radius:16px;padding:12px;margin:10px 0;background:#ffffff08}#v8settings summary{cursor:pointer;font-weight:700;color:var(--edge)}#v8settings .v5setting{flex-wrap:wrap}#v8settings select{max-width:100%;background:var(--surface);color:var(--text);border:1px solid #ffffff40;border-radius:12px;padding:8px}html.v8nofps .fps-pill,html.v8noisland #v5island{display:none!important}html.v8flat .glass-card,html.v8flat button{box-shadow:none!important}html.v8contrast{--muted:#e4f5ef!important}html.v8contrast .sub,html.v8contrast .file-toolbar-info{color:#e4f5ef!important}html.v8motion *,html.v8motion *:before,html.v8motion *:after{animation:none!important;transition:none!important;scroll-behavior:auto!important}html.v8motion button{transform:none!important}html.v8large section,html.v8large .modal-card{font-size:16px}html.v8large .line span,html.v8large button,html.v8large input{font-size:14px}html.v8round .glass-card{border-radius:32px}html.v8square .glass-card{border-radius:14px}html.v8quiet #toast{display:none!important}


#v9tools{display:flex;flex-wrap:wrap;gap:6px;margin:12px}#v9tools button{flex:1;min-width:0}#v9modal .modal-card{max-height:85dvh;overflow:auto;width:min(94vw,620px)}#v9content input,#v9content select,#v9content textarea{max-width:100%;width:100%;min-width:0}#v9content select{background:#15251f;color:white;padding:10px;border-radius:12px}#v9content button{white-space:normal}#v9content .line{overflow-wrap:anywhere}.v9edge .glass-card{border-top-color:var(--edge)!important}.v9one #v5nav{width:min(94%,390px)}.v9privacy input[type=password]{filter:blur(4px)}.v9privacy input[type=password]:focus{filter:none}#v9content canvas{width:100%;height:140px}#v9content pre{max-height:180px;overflow:auto}


#v9tools{display:grid!important;grid-template-columns:repeat(5,minmax(0,1fr));gap:8px;max-width:100%;}
#v9tools button{display:flex!important;flex-direction:column;align-items:center;justify-content:center;gap:5px;min-width:0!important;width:100%!important;margin:0!important;padding:9px 3px!important;min-height:60px;aspect-ratio:auto!important;border-radius:18px!important;white-space:nowrap!important;word-break:normal!important;overflow-wrap:normal!important;font-size:12px!important;line-height:1.25!important;}
#v9tools .tool-icon{font-size:19px;line-height:1;display:block;}
#v9tools .tool-label{display:block;white-space:nowrap!important;word-break:normal!important;overflow-wrap:normal!important;}
@media(max-width:420px){#v9tools{grid-template-columns:repeat(3,minmax(0,1fr));gap:7px;}#v9tools button{min-height:54px;}}
@media(max-width:300px){#v9tools{grid-template-columns:repeat(2,minmax(0,1fr));}}


#eliteTools{display:grid;grid-template-columns:repeat(auto-fit,minmax(95px,1fr));gap:8px;margin:12px}#eliteTools button{margin:0;min-width:0;white-space:normal;overflow-wrap:normal;padding:12px 4px}#eliteModal .modal-card{max-height:85dvh;overflow:auto}#eliteModal input,#eliteModal select,#eliteSettings select{max-width:100%;min-width:0}#eliteSettings details{margin:10px 0}#eliteSettings label{gap:8px;flex-wrap:wrap}#eliteQuick{position:fixed;right:14px;bottom:84px;z-index:35;width:48px;height:48px;padding:0;font-size:25px}#eliteLock{position:fixed;inset:0;z-index:20000;background:radial-gradient(ellipse at top,var(--glow),var(--base));display:grid;place-items:center;padding:20px}#eliteLock article{width:min(100%,380px);text-align:center;padding:24px}#eliteLock input{width:100%}.eliteSplit{display:grid;gap:10px;grid-template-columns:repeat(2,minmax(0,1fr))}.eliteSplit textarea{min-height:160px}.eliteMinimal button{transition:none!important}.eliteNoGlow .glass-card{box-shadow:none!important}.eliteMono{font-family:monospace!important}.eliteDense section{padding:10px!important}.elitePrivate input[type=password]{filter:blur(3px)}.elitePrivate input[type=password]:focus{filter:none}.eliteSide #v5nav{left:auto;right:8px;transform:none;width:90px;bottom:20%;flex-direction:column;border-radius:20px}.eliteSide #v5bubble{display:none}.eliteSide #v5nav button{padding:12px 4px}.eliteSide body{padding-right:100px}.eliteLeft #v5nav{right:auto;left:8px}.eliteLeft body{padding-right:0;padding-left:100px}@media(max-width:600px){.eliteSplit{grid-template-columns:1fr}.eliteSide #v5nav{left:50%;right:auto;transform:translateX(-50%);width:94%;bottom:12px;flex-direction:row}.eliteSide body,.eliteLeft body{padding-left:0;padding-right:0}}@media(prefers-reduced-motion:no-preference){#eliteModal:not([hidden]) .modal-card{animation:eliteIn .22s ease-out}@keyframes eliteIn{from{transform:translateY(12px);opacity:0}to{transform:none;opacity:1}}}


#infTools,#infWidgets{display:grid;grid-template-columns:repeat(auto-fit,minmax(min(100%,105px),1fr));gap:8px;margin:12px}#infTools button{margin:0;min-width:0;padding:12px 4px;white-space:normal;overflow-wrap:normal}#infModal .modal-card{width:min(94vw,650px);max-height:85dvh;overflow:auto}#infBody input:not([type=checkbox]),#infBody select{max-width:100%;min-width:0;width:100%}#infBody label{display:flex;gap:8px;align-items:center;justify-content:space-between;flex-wrap:wrap;margin:10px 0}#infBody input[type=range]{width:100%}#infWidgets .glass-card{padding:12px;min-width:0}#infWidgets button{padding:5px 9px}html.infAdaptive .modal-bg{backdrop-filter:none!important;-webkit-backdrop-filter:none!important}html.infAdaptive .glass-card{box-shadow:inset 0 1px 0 #ffffff30!important}html.infDepth button:active{filter:brightness(1.18)}html.infBreath .brand svg{animation:infBreath 3s ease-in-out infinite}@keyframes infBreath{50%{opacity:.55}}html.infPaused *,html.infAdaptive *{animation-play-state:paused!important}#infStandby{position:fixed;inset:0;z-index:100000;background:var(--base);display:grid;place-content:center;text-align:center;padding:20px}#infStandby[hidden]{display:none!important}.infRipple{position:fixed;pointer-events:none;z-index:100001;width:36px;height:36px;border:1px solid var(--edge);border-radius:50%;will-change:transform,opacity}html.infDock #v5nav button{transition:transform .2s}html.infDock #v5nav button:hover{transform:translateY(-5px) scale(1.08)}@media(max-width:420px){#infTools{grid-template-columns:repeat(2,minmax(0,1fr))}}@media(prefers-reduced-motion:reduce){.infRipple{display:none}html.infBreath .brand svg{animation:none}}


html.xns-locked body > :not(#auth):not(.xns-fog-bg):not(.xns-fog-mist):not(script):not(style){display:none!important}
html.xns-locked body{min-height:100dvh;display:grid;place-items:center;padding:16px;overflow:hidden}
html.xns-locked #auth{display:block!important;width:min(100%,420px);margin:0;z-index:10}
html.xns-locked #auth input{width:100%;min-width:0}


#xnsControlsToggle{display:flex;align-items:center;justify-content:space-between;width:calc(100% - 24px);margin:12px auto;padding:15px 18px;min-height:48px;border-radius:20px;gap:10px;white-space:nowrap;box-sizing:border-box}
#xnsControlsToggle .arrow{transition:transform .2s ease}#xnsControlsToggle[aria-expanded=true] .arrow{transform:rotate(180deg)}
#xnsExtraControls[hidden]{display:none!important}#xnsExtraControls{min-width:0;width:100%;box-sizing:border-box}html.xns-locked #xnsControlsToggle,html.xns-locked #xnsExtraControls{display:none!important}

html[data-preview-role=project] .admin-brand-only{display:none!important}
.supreme-tools{display:grid;grid-template-columns:repeat(auto-fit,minmax(min(100%,125px),1fr));gap:8px;padding:10px 12px}.supreme-tools button{min-width:0;white-space:normal;overflow-wrap:normal;margin:0}.supreme-box{width:min(94vw,560px);max-height:85dvh;overflow:auto;margin:auto;padding:18px;background:var(--base,#10251e)!important}.supreme-box label{display:flex;flex-wrap:wrap;align-items:center;justify-content:space-between;gap:8px;margin:10px 0}.supreme-box input:not([type=checkbox]),.supreme-box select{max-width:100%;min-width:0;flex:1 1 140px;color:inherit;background:#152b24;border:1px solid #ffffff40;border-radius:10px;padding:8px}.supreme-box details{padding:12px 0;border-bottom:1px solid #ffffff22}.supreme-box summary{cursor:pointer;font-weight:700}.supreme-banner{margin:12px;padding:12px;overflow-wrap:anywhere}#supremeModal:not([hidden]){display:flex;position:fixed;inset:0;z-index:99999;align-items:center;justify-content:center;background:#0009;backdrop-filter:blur(14px)}html.xns-locked #supremeModal{display:none!important}
:root{--bg:#061611;--accent:#a0f5cf;--border:#205747} body{background-color:var(--bg)} .v12controls{margin:12px;padding:14px;min-width:0} .v12controls button{white-space:normal} .v12controls input,.v12controls select{max-width:100%} .v12controls label{display:block;margin:8px 0} .v12controls select{background:#10251e;color:white;padding:8px;border-radius:10px} @media(max-width:600px){header{padding:12px} .row-inputs>*{max-width:100%} .brand{min-width:0} .brand h1{overflow-wrap:anywhere}} </style></head><body>
<div class="xns-fog-mist" aria-hidden="true"></div>
<div class="xns-fog-bg" aria-hidden="true">
  <div class="xns-fog-row">XNS &nbsp; XNS &nbsp; XNS</div>
  <div class="xns-fog-row alt">XNS &nbsp; XNS &nbsp; XNS</div>
  <div class="xns-fog-row">XNS &nbsp; XNS &nbsp; XNS</div>
</div>
<div class="glass-card box">
  <div style="margin-bottom:12px">{{ logo|safe }}</div>
  <h1 style="margin:0 0 8px;font-size:20px;color:#ff8fa0">Access Revoked / 404</h1>
  <p style="color:var(--muted);font-size:13.5px;margin:0">This project has been deleted or disabled by the administrator.</p>
</div></body></html>'''

SHARED_LOGIN_HTML = r'''<!doctype html>
<html lang="en"><head><meta charset="utf-8"><meta name="viewport" content="width=device-width,initial-scale=1">
<title>{{ project }} // XNS HOST</title>
<style>''' + BASE_CSS + r'''
  body{display:flex;align-items:center;justify-content:center;padding:20px}
  .box{max-width:400px;width:100%;padding:32px 26px;text-align:center}
  .badge{display:inline-block;padding:4px 12px;border-radius:99px;font-size:11px;font-weight:700;letter-spacing:1.2px;color:var(--accent);background:rgba(52,245,197,0.12);border:1px solid rgba(52,245,197,0.3);margin:10px 0}
  input,button{width:100%;margin-top:10px}
</style><style>
  :root{
    --bg:#03060e;
    --glass:linear-gradient(155deg, rgba(15,28,48,0.88), rgba(7,14,26,0.94));
    --glass-sub:rgba(5,11,21,0.82);
    --border:rgba(52,245,197,0.22);
    --border-bright:rgba(52,245,197,0.55);
    --accent:#34f5c5;
    --accent2:#38bdf8;
    --purple:#a855f7;
    --danger:#ff6b81;
    --warn:#fbbf24;
    --text:#f0f9ff;
    --muted:#8baac4;
  }
  *{box-sizing:border-box;-webkit-tap-highlight-color:transparent}
  html,body{
    margin:0;min-height:100vh;color:var(--text);
    font:14px/1.5 'Inter','Segoe UI',system-ui,-apple-system,sans-serif;
    background-color:#03060e;
    background-image:
      radial-gradient(circle at 12% 8%, rgba(56,189,248,0.18) 0%, transparent 42%),
      radial-gradient(circle at 88% 85%, rgba(52,245,197,0.15) 0%, transparent 45%),
      radial-gradient(circle at 50% 45%, rgba(168,85,247,0.11) 0%, transparent 55%);
    overflow-x:hidden;
    position:relative;
    -webkit-font-smoothing:antialiased;
    text-rendering:optimizeSpeed;
  }

  /* 120FPS Hardware-Accelerated Foggy XNS Watermark */
  .xns-fog-bg{
    position:fixed;inset:0;z-index:0;pointer-events:none;user-select:none;
    overflow:hidden;display:flex;flex-direction:column;justify-content:space-around;align-items:center;
    contain:strict;will-change:transform;transform:translate3d(0,0,0);
  }
  .xns-fog-row{
    white-space:nowrap;font-weight:900;letter-spacing:0.28em;
    font-size:clamp(68px, 16vw, 180px);line-height:1;
    color:rgba(180,235,255,0.03);
    text-shadow:0 0 32px rgba(52,245,197,0.08);
    transform:rotate(-8deg) translate3d(0,0,0);
  }
  .xns-fog-row.alt{
    color:rgba(168,85,247,0.026);
    text-shadow:0 0 36px rgba(168,85,247,0.08);
    transform:rotate(-8deg) translate3d(6%,0,0);
  }
  .xns-fog-mist{
    position:fixed;inset:0;z-index:0;pointer-events:none;
    background:radial-gradient(ellipse at 50% 45%, rgba(52,245,197,0.045) 0%, transparent 68%);
    contain:strict;transform:translate3d(0,0,0);
  }
  header, main, section, .grid, .box, .modal-bg, .xns-footer{position:relative;z-index:1}
  .modal-bg{z-index:999}

  .glass-card{
    background:var(--glass);
    border:1px solid var(--border);
    border-top-color:rgba(255,255,255,0.16);
    border-left-color:rgba(255,255,255,0.11);
    border-radius:18px;
    box-shadow:0 12px 28px rgba(0,0,0,0.45), inset 0 1px 0 rgba(255,255,255,0.10);
    contain:content;
  }

  header{
    margin:12px;padding:15px 20px;
    display:flex;flex-wrap:wrap;align-items:center;justify-content:space-between;gap:12px;
  }
  .brand{display:flex;align-items:center;gap:12px}
  .brand h1{
    margin:0;font-size:21px;letter-spacing:1.6px;font-weight:900;
    background:linear-gradient(90deg,#34f5c5,#38bdf8,#c084fc);
    -webkit-background-clip:text;-webkit-text-fill-color:transparent;
  }
  .brand .sub{font-size:11.5px;color:var(--muted);letter-spacing:0.4px;font-weight:600}
  .xns-crown{
    display:inline-flex;align-items:center;gap:5px;padding:3px 9px;border-radius:999px;
    font-size:10px;font-weight:800;letter-spacing:1.1px;text-transform:uppercase;
    background:linear-gradient(90deg,rgba(52,245,197,0.16),rgba(168,85,247,0.16));
    border:1px solid rgba(52,245,197,0.38);color:#9bfbe2;margin-left:6px;vertical-align:middle;
  }

  .meters{display:flex;flex-wrap:wrap;gap:8px;align-items:center}
  .meter{
    background:rgba(5,10,18,0.9);border:1px solid rgba(52,245,197,0.22);
    border-radius:12px;padding:6px 11px;min-width:82px;
  }
  .meter-top{display:flex;justify-content:space-between;font-size:11px;font-weight:700;color:#b8f9e6;margin-bottom:4px}
  .meter-bar{height:4px;border-radius:99px;background:rgba(255,255,255,0.08);overflow:hidden}
  .meter-fill{height:100%;border-radius:99px;background:linear-gradient(90deg,#34f5c5,#38bdf8);transition:width .25s linear}

  .pill{
    padding:6px 13px;border-radius:999px;font-size:12px;font-weight:700;
    background:rgba(52,245,197,0.12);border:1px solid rgba(52,245,197,0.32);color:#9bfbe2;
  }
  .fps-pill{
    padding:5px 10px;border-radius:999px;font-size:11px;font-weight:800;letter-spacing:0.5px;
    background:rgba(56,189,248,0.13);border:1px solid rgba(56,189,248,0.35);color:#7dd3fc;
    font-variant-numeric:tabular-nums;
  }
  .badge-live{
    display:inline-flex;align-items:center;gap:5px;padding:3px 9px;border-radius:99px;
    font-size:11px;font-weight:700;background:rgba(52,245,197,0.14);color:#34f5c5;border:1px solid rgba(52,245,197,0.35);
  }
  .badge-idle{
    display:inline-block;padding:3px 9px;border-radius:99px;
    font-size:11px;font-weight:600;background:rgba(255,255,255,0.06);color:var(--muted);
  }

  section{padding:16px;margin:12px}
  h2{
    margin:0 0 11px;font-size:11.5px;text-transform:uppercase;letter-spacing:1.3px;
    color:var(--accent);display:flex;align-items:center;gap:8px;font-weight:800;
  }
  h2::before{content:'';width:6px;height:6px;border-radius:50%;background:var(--accent);box-shadow:0 0 8px var(--accent)}

  input,textarea{
    font:inherit;background:var(--glass-sub);color:#f0f9ff;
    border:1px solid rgba(120,175,215,0.26);border-radius:12px;
    padding:10px 13px;margin:3px 0;outline:none;
  }
  input:focus,textarea:focus{border-color:var(--accent)}
  button{
    font:inherit;font-weight:600;font-size:12.5px;cursor:pointer;
    background:rgba(52,245,197,0.12);color:#85f7d7;
    border:1px solid rgba(52,245,197,0.32);border-radius:11px;
    padding:8px 13px;margin:2px;
    transition:transform .06s cubic-bezier(.2,.8,.2,1);
    will-change:transform;
  }
  button:active{transform:scale3d(0.96,0.96,1)}
  button.primary{
    background:linear-gradient(135deg,#34f5c5,#29b6f6);color:#031219;border:none;font-weight:700;
  }
  button.danger{
    background:rgba(255,107,129,0.14);color:#ff94a4;border-color:rgba(255,107,129,0.34);
  }
  button.share{
    background:rgba(56,189,248,0.14);color:#7dd3fc;border-color:rgba(56,189,248,0.36);
  }
  button.purple{
    background:rgba(168,85,247,0.16);color:#d8b4fe;border-color:rgba(168,85,247,0.4);
  }
  button.warn{
    background:rgba(251,191,36,0.14);color:#fde68a;border-color:rgba(251,191,36,0.38);
  }

  .term-wrap{
    background:#03070e;border:1px solid rgba(52,245,197,0.3);
    border-radius:14px;overflow:hidden;box-shadow:inset 0 2px 10px rgba(0,0,0,0.65);
  }
  .term-head{
    background:rgba(14,24,40,0.95);padding:8px 13px;
    border-bottom:1px solid rgba(255,255,255,0.08);
    display:flex;align-items:center;justify-content:space-between;gap:8px;
    font-size:11.5px;color:var(--muted);
  }
  .dots{display:flex;gap:5px}
  .dots i{width:9px;height:9px;border-radius:50%;display:inline-block}
  .term-wrap pre{
    margin:0;border:none;border-radius:0;background:transparent;
    height:245px;padding:13px;color:#d6eeff;
  }
  .stdin-bar{
    display:flex;align-items:center;gap:6px;padding:8px 10px;
    background:rgba(9,17,29,0.98);border-top:1px solid rgba(52,245,197,0.24);
  }
  .stdin-prompt{color:var(--accent);font-family:monospace;font-weight:800;font-size:14px;padding-left:4px}
  .stdin-bar input{
    flex:1;margin:0;border:none;background:transparent;padding:7px 8px;
    font-family:'JetBrains Mono','Fira Code',monospace;font-size:13px;color:#fff;
  }
  .stdin-bar input:focus{box-shadow:none}

  textarea,pre{
    width:100%;background:#03070e;border:1px solid rgba(120,175,215,0.22);
    border-radius:12px;padding:13px;white-space:pre-wrap;overflow:auto;
    font-family:'JetBrains Mono','Fira Code',monospace;font-size:12.5px;color:#cde6f7;
  }
  textarea{min-height:230px;margin-top:8px}
  [hidden]{display:none!important}

  .line{
    display:flex;flex-direction:column;align-items:stretch;gap:8px;
    background:rgba(8,15,28,0.78);
    border:1px solid rgba(255,255,255,0.08);
    border-radius:14px;padding:11px 13px;margin-top:8px;
    contain:layout style;
  }
  .line.active{border-color:var(--accent);background:rgba(13,29,46,0.94)}
  .line span{
    display:block;width:100%;overflow-wrap:anywhere;word-break:break-word;
    font-weight:600;font-size:13px;color:#e6f6ff;line-height:1.4;
  }
  .line-btns{display:flex;flex-wrap:wrap;gap:6px;align-items:center}
  .line-btns button{margin:0;padding:6px 11px;font-size:12px}

  .file-toolbar{
    display:flex;flex-wrap:wrap;align-items:center;justify-content:space-between;gap:8px;
    margin-top:10px;padding:8px 12px;border-radius:13px;
    background:rgba(7,14,26,0.76);border:1px solid rgba(130,225,255,0.16);
  }
  .file-toolbar-info{font-size:12px;color:var(--muted);font-weight:600}
  .file-toolbar-btns{display:flex;flex-wrap:wrap;gap:6px;align-items:center}
  .row-inputs{display:flex;flex-wrap:wrap;gap:8px;align-items:center}
  .row-inputs input{flex:1;min-width:130px}

  .zip-crumb{
    display:flex;align-items:center;justify-content:space-between;flex-wrap:wrap;gap:8px;
    margin-top:8px;padding:9px 13px;border-radius:13px;
    background:linear-gradient(135deg, rgba(56,189,248,0.18), rgba(168,85,247,0.16));
    border:1px solid rgba(56,189,248,0.4);
  }
  .zip-crumb-path{font-size:12.5px;font-weight:700;color:#bae6fd;display:flex;align-items:center;gap:6px}
  .line.zip-folder{
    background:linear-gradient(135deg, rgba(16,32,58,0.84), rgba(11,22,42,0.9));
    border-color:rgba(56,189,248,0.36);
  }
  .zip-tag{
    display:inline-block;padding:2px 8px;border-radius:99px;font-size:10.5px;font-weight:700;
    background:rgba(56,189,248,0.18);color:#7dd3fc;border:1px solid rgba(56,189,248,0.38);
    margin-left:6px;vertical-align:middle;
  }

  .xns-footer{
    text-align:center;padding:14px 12px 22px;font-size:11.5px;font-weight:700;
    letter-spacing:1.4px;text-transform:uppercase;color:rgba(155,251,226,0.55);
  }
  .xns-footer b{
    background:linear-gradient(90deg,#34f5c5,#38bdf8,#c084fc);
    -webkit-background-clip:text;-webkit-text-fill-color:transparent;
  }

  #toast{
    position:fixed;bottom:18px;right:18px;z-index:9999;
    padding:11px 16px;border-radius:12px;font-size:13px;font-weight:600;
    background:#0c1624;border:1px solid var(--accent);color:#fff;
    box-shadow:0 10px 25px rgba(0,0,0,0.6);
    transform:translate3d(0,80px,0);opacity:0;
    transition:transform .16s cubic-bezier(.2,.8,.2,1), opacity .16s linear;
    pointer-events:none;will-change:transform,opacity;
  }
  #toast.show{transform:translate3d(0,0,0);opacity:1}

/* XNS Liquid Glass — static optics, compositor-driven motion */
:root{--bg:#080b13;--glass:linear-gradient(145deg,#d9eaff25,#8fa8d00a 48%,#c7e0ff14);--glass-sub:#101724a8;--border:#d7e8ff30;--accent:#b8d8ff;--muted:#a5b4ca;--text:#f5f8ff}
html,body{background:#080b13;color:var(--text);font-family:-apple-system,BlinkMacSystemFont,"Segoe UI",system-ui,sans-serif;letter-spacing:.05px}
body{background-image:radial-gradient(ellipse at 12% 8%,#304b75 0%,transparent 48%),radial-gradient(ellipse at 88% 55%,#263c52 0%,transparent 52%),radial-gradient(ellipse at 30% 100%,#322b49,transparent 55%);background-attachment:fixed}
.xns-fog-bg{opacity:.55;will-change:auto;transform:none}.xns-fog-row{color:#dceaff0b;text-shadow:none}.xns-fog-mist{display:none}
.glass-card{border-radius:28px;border:1px solid #dceaff35;border-top-color:#f4f9ff70;background:var(--glass);box-shadow:inset 0 1px 1px #ffffff35,inset 0 -1px 2px #ffffff12,0 14px 36px #0005;contain:none;backdrop-filter:blur(14px) saturate(145%);-webkit-backdrop-filter:blur(14px) saturate(145%)}
header.glass-card{padding:18px 22px}.brand h1{background:linear-gradient(100deg,#fff,#a9caff);-webkit-background-clip:text;font-weight:750;letter-spacing:.5px}.brand .sub{overflow-wrap:anywhere}.brand{min-width:0}.brand>div{min-width:0}
section{padding:20px}h2{color:#d8e8ff;letter-spacing:.8px}h2::before{background:#b8d8ff;box-shadow:none}
button,button.primary,button.share,button.purple,button.warn,button.danger{position:relative;border-radius:999px;border:1px solid #e0edff40;border-top-color:#ffffff70;background:linear-gradient(150deg,#e2efff30,#a6c3ed10);color:#f0f6ff;box-shadow:inset 0 1px 2px #ffffff30,0 3px 9px #0003;min-height:36px;padding:9px 15px;will-change:auto;transition:transform .48s cubic-bezier(.18,1.5,.32,1);touch-action:manipulation;overflow:hidden;isolation:isolate}
button.primary{background:linear-gradient(150deg,#dcecff,#8cafe0);color:#13243c;border-color:#e8f4ff}button.danger{color:#ffb3c1;background:linear-gradient(145deg,#ff78952a,#ff789509)}button.warn{color:#ffe1a0}button.purple{color:#e0ceff}button.share{color:#c5e5ff}
button:active{transform:scale(1.06,.89);transition-duration:.09s}button:disabled{opacity:.45;cursor:not-allowed}button:focus-visible{outline:2px solid #b8d8ff;outline-offset:3px}
button.xns-held{will-change:transform;transition:none}button.xns-held:after{content:'';position:absolute;inset:0;pointer-events:none;background:radial-gradient(circle at var(--lx,50%) var(--ly,30%),#ffffff55,transparent 65%);z-index:-1}
input,textarea{border-radius:16px;background:#0b13228c;border-color:#d5e7ff30;color:#f5f8ff;min-width:0}input:focus,textarea:focus{border-color:#b8d8ff}input[type=file]{max-width:100%}input::file-selector-button{border:0;border-radius:999px;padding:7px 12px;background:#c5d9f32b;color:#fff}
.line,.file-toolbar,.meter,.stat-box,.user-card,.zip-crumb{background:linear-gradient(145deg,#d5e8ff13,#10182770)!important;border-color:#dceaff25!important;border-radius:19px;box-shadow:inset 0 1px 0 #ffffff18;min-width:0}.line.active{border-color:#a8caff!important}.meter-fill{background:linear-gradient(90deg,#81aaff,#d9eaff)}.meter-top{color:#dceaff}.pill,.fps-pill,.xns-crown{background:#c9dfff14;border-color:#dceaff35;color:#dceaff}.term-wrap{border-radius:21px;border-color:#dceaff30}.term-head,.stdin-bar{background:#182337}.modal-bg{background:#050912b8!important}.modal-card,.modal-wide{background:linear-gradient(145deg,#33445eeb,#121c2bed)!important}.xns-footer{color:#a9bbd0}#toast{border-radius:22px;background:#25354a;border-color:#cce2ff66}
@media(max-width:600px){header,section{margin:9px;padding:15px}button{min-height:40px}.glass-card{border-radius:23px;backdrop-filter:blur(8px);-webkit-backdrop-filter:blur(8px)}.row-inputs>*{max-width:100%}.share-box{flex-wrap:wrap}.meters{max-width:100%}}
html.xns-lite .glass-card{backdrop-filter:none;-webkit-backdrop-filter:none;background:linear-gradient(145deg,#29384e,#141d2c)}
@media(prefers-reduced-motion:reduce){button,#toast,.meter-fill{transition:none!important}button:active{transform:none}}
/* Fluid performance: static optical glass, compositor-only touch motion */
body{background-attachment:scroll}
.xns-fog-bg{display:none}
.glass-card,html.xns-lite .glass-card{backdrop-filter:none!important;-webkit-backdrop-filter:none!important;background:linear-gradient(145deg,#dceaff20,#91b4df09 48%,#10182755)!important;box-shadow:inset 0 1px 1px #ffffff55,inset 0 -1px 1px #ffffff15,0 6px 18px #0003}
button.xns-held:after{display:none!important}
button{transition:transform calc(.34s / var(--speed,1)) cubic-bezier(.18,1.45,.35,1);touch-action:manipulation}
button.xns-held{transition:none!important;will-change:transform}
button:active{transform:scale(1.06,.92)}
@media(prefers-reduced-motion:reduce){button{transition:none!important}button:active{transform:none}}



  main{display:grid;grid-template-columns:360px 1fr;align-items:start}
  @media(max-width:880px){main{display:block}}
  #auth{max-width:420px;margin:70px auto;text-align:center;padding:32px 26px}
  #auth input,#auth button{width:100%;margin-top:10px}

  .modal-bg{
    position:fixed;inset:0;background:rgba(2,5,11,0.85);
    display:flex;align-items:center;justify-content:center;z-index:999;padding:12px;overflow-y:auto;
  }
  .modal-card{max-width:460px;width:100%;padding:22px;margin:auto}
  .modal-wide{max-width:880px;width:100%;padding:22px;margin:auto;max-height:92vh;overflow-y:auto}
  .share-box{display:flex;gap:8px;margin:14px 0}
  .share-box input{flex:1;font-size:13px;color:#34f5c5}

  .stat-grid{display:grid;grid-template-columns:repeat(auto-fit,minmax(130px,1fr));gap:10px;margin-bottom:16px}
  .stat-box{
    background:rgba(6,12,22,0.88);border:1px solid rgba(52,245,197,0.22);
    border-radius:14px;padding:12px 14px;text-align:center;
  }
  .stat-box .num{font-size:20px;font-weight:800;color:#34f5c5}
  .stat-box .lbl{font-size:11px;color:var(--muted);text-transform:uppercase;letter-spacing:0.8px}

  .user-card{
    background:rgba(7,13,24,0.88);border:1px solid rgba(120,175,215,0.2);
    border-radius:14px;padding:14px;margin-bottom:12px;
  }
  .user-head{display:flex;flex-wrap:wrap;align-items:center;justify-content:space-between;gap:8px;margin-bottom:8px}
  .user-title{font-size:16px;font-weight:700;color:#fff;display:flex;align-items:center;gap:8px}

/* Modal-only frosted backdrop: no blur during normal scrolling. */
.modal-bg:not([hidden]){background:rgba(5,9,18,.65)!important;-webkit-backdrop-filter:blur(12px)!important;backdrop-filter:blur(12px)!important;overscroll-behavior:contain;}
.modal-bg > .glass-card{background:linear-gradient(145deg,#34445c,#182335 65%,#101a2a)!important;box-shadow:inset 0 1px 1px #ffffff55,0 20px 60px #0008!important;border-color:#dceaff55!important;}
.modal-bg .share-box input{min-width:0;width:0;flex:1;}
@supports not ((backdrop-filter:blur(1px)) or (-webkit-backdrop-filter:blur(1px))){.modal-bg:not([hidden]){background:rgba(5,9,18,.94)!important;}}


/* V4: sapphire optical glass, legible type and modal-only blur */
:root{--text:#f5f8ff;--muted:#b6c5dd;--accent:#8bcaff;--accent2:#a9baff}
body{background-color:#080e1b;background-image:radial-gradient(ellipse at 8% 0%,#294c78,transparent 55%),radial-gradient(ellipse at 100% 65%,#30294f,transparent 52%);font-size:14px;line-height:1.6}
.glass-card,html.xns-lite .glass-card{background:linear-gradient(145deg,#b8d7ff24,#819bd012 48%,#111b2d88)!important;border-color:#b9d5ff42;border-top-color:#e5f1ff80}
.brand h1{font-size:24px;letter-spacing:-.6px;font-weight:750}.brand .sub{font-size:11px;letter-spacing:.2px;color:#b6c5dd;font-weight:500}
h2{font-size:13px;letter-spacing:.45px;color:#e3edff;font-weight:700}h2::before{background:#91c8ff}
button,button.primary,button.share,button.purple,button.warn,button.danger{font-size:13px;font-weight:650;min-height:40px}button.primary{background:linear-gradient(145deg,#e6f4ff,#91baff);color:#10233e}button.danger{color:#ffc1cd}button.share{color:#c9e6ff}button.warn{color:#ffe1a0}
input,textarea{font-size:16px;color:#f4f8ff;background:#0b1426d9;border-color:#a9c9ff45}input::placeholder,textarea::placeholder{color:#a5b5ce;opacity:1}
.line span{font-size:14px;color:#edf4ff}.file-toolbar-info,.term-head,.stat-box .lbl{color:#c2cfe4}.meter-top{font-size:12px;gap:8px}.meter-fill{background:linear-gradient(90deg,#77b7ff,#c0d9ff)}.stat-box .num{color:#a9d5ff}.badge-live{color:#9af2cb}.xns-footer{color:#aabbd5}
.modal-bg:not([hidden]){background:#070d1ab0!important;backdrop-filter:blur(14px)!important;-webkit-backdrop-filter:blur(14px)!important;z-index:9999}
.modal-bg>.glass-card{background:linear-gradient(145deg,#354b6b,#1c2b43 55%,#111c30)!important;border-color:#d1e4ff75!important;color:#f6f9ff;box-shadow:inset 0 1px 1px #ffffff66,0 18px 45px #0009!important}
.modal-bg p{color:#d0ddf1!important;font-size:14px}.modal-bg h2{font-size:15px;color:#fff}.modal-bg .share-box{flex-wrap:nowrap}.modal-bg .share-box input{color:#b5e0ff;font-size:13px}.modal-bg .share-box button{flex-shrink:0}
body:has(.modal-bg:not([hidden])){overflow:hidden}
@supports not ((backdrop-filter:blur(1px)) or (-webkit-backdrop-filter:blur(1px))){.modal-bg:not([hidden]){background:#070d1af5!important}}
@media(max-width:600px){.brand h1{font-size:21px}section{padding:16px}.modal-card,.modal-wide{padding:18px;max-height:88dvh;overflow:auto}.line-btns button{min-height:38px}.row-inputs input{width:100%}}


:root{--base:#061611;--glow:#205747;--edge:#a0f5cf;--surface:#16382e;--accent:var(--edge);--muted:#b7cfc7;--opacity:.59;--blur:14px;--speed:1;--elastic:.75;color-scheme:dark}
body{background:radial-gradient(ellipse at 10% 0%,var(--glow),transparent 58%),var(--base);padding-bottom:100px;font-size:14px} .glass-card,html.xns-lite .glass-card{background:linear-gradient(145deg,#ffffff16,transparent 48%),color-mix(in srgb,var(--surface) calc(var(--opacity)*100%),transparent)!important;border-color:color-mix(in srgb,var(--edge) 35%,transparent);border-top-color:#ffffff85;box-shadow:inset 0 1px 2px #ffffff65,inset 1px 0 1px #ffffff25,inset 0 -2px 2px #ffffff14,0 8px 22px #0004}
.brand h1{background:linear-gradient(100deg,#fff,var(--edge));background-clip:text;-webkit-background-clip:text}.brand .sub,.file-toolbar-info,.term-head,.stat-box .lbl{color:var(--muted)} h2{color:#e9f7f0}h2::before{background:var(--edge)}.line,.file-toolbar,.meter,.stat-box,.user-card,.zip-crumb{background:linear-gradient(145deg,#ffffff12,#00000025)!important;border-color:#ffffff20!important}.line.active{border-color:var(--edge)!important}.meter-fill{background:linear-gradient(90deg,var(--glow),var(--edge))}.meter-top,.stat-box .num,.pill,.fps-pill,.xns-crown{color:var(--edge)}.pill,.fps-pill,.xns-crown{background:#ffffff0d;border-color:#ffffff30}button.primary{background:linear-gradient(145deg,#f1fff8,var(--edge));color:#09251b;border-color:#ffffffa0}button,button.share,button.purple{background:linear-gradient(155deg,#ffffff29,#ffffff08);color:#edf9f5;border-color:#ffffff40;border-top-color:#ffffff88}button.danger{color:#ffc0cb}button.warn{color:#ffe2a8}input,textarea{background:#0005;border-color:#ffffff30}input:focus,textarea:focus{border-color:var(--edge);outline:1px solid var(--edge)}.term-head,.stdin-bar{background:var(--surface)}.term-wrap pre{color:#b5f5ce}.modal-bg:not([hidden]){backdrop-filter:blur(var(--blur))!important;-webkit-backdrop-filter:blur(var(--blur))!important;background:#000a!important}.modal-bg>.glass-card{background:linear-gradient(145deg,var(--surface),var(--base))!important;border-color:var(--edge)!important}.modal-bg .share-box input{color:var(--edge)}
#v5island{position:sticky;top:8px;z-index:10;margin:10px auto;width:max-content;max-width:94%;background:#050a08;border:1px solid #ffffff30;border-radius:40px;padding:9px 18px;color:#e9fff5;box-shadow:0 4px 15px #0005;cursor:pointer}#v5island span{color:var(--edge)}#v5nav{position:fixed;z-index:30;bottom: max(12px,env(safe-area-inset-bottom));left:50%;transform:translateX(-50%);width:min(94%,520px);display:flex;padding:5px;border-radius:40px;background:var(--surface);border:1px solid #ffffff60;box-shadow:inset 0 1px 2px #ffffff55,0 8px 24px #0008}#v5nav button{flex:1;min-width:0;z-index:1;background:none;border:0;box-shadow:none;margin:0;padding:10px 2px;font-size:11px}#v5bubble{position:absolute;left:5px;top:5px;bottom:5px;width:calc((100% - 10px)/5);border-radius:40px;background:linear-gradient(145deg,#ffffff45,#ffffff12);border:1px solid #ffffff70;pointer-events:none;transition:transform .4s cubic-bezier(.2,1.4,.3,1)}.v5setting{display:flex;align-items:center;justify-content:space-between;gap:12px;margin:12px 0}.v5setting input[type=range]{width:45%;accent-color:var(--edge);padding:0}.v5setting input[type=checkbox]{appearance:none;width:48px;height:27px;border-radius:30px;position:relative;background:#ffffff20;padding:0;flex:none}.v5setting input[type=checkbox]:before{content:'';position:absolute;top:3px;left:3px;width:19px;height:19px;border-radius:50%;background:white;transition:transform .3s cubic-bezier(.2,1.5,.3,1)}.v5setting input:checked{background:var(--glow)}.v5setting input:checked:before{transform:translateX(21px)}#v5themes{display:grid;grid-template-columns:repeat(2,1fr);gap:6px}#v5themes button{border:1px solid #ffffff55}.xns-lite .glass-card{box-shadow:inset 0 1px 1px #ffffff50!important}.xns-lite .modal-bg{backdrop-filter:none!important;-webkit-backdrop-filter:none!important;background:#000e!important}#v5settings .modal-card{max-height:88dvh;overflow:auto}.meter{flex:1;min-width:85px}.meters{flex:1}.v5skeleton{height:12px;border-radius:12px;background:#ffffff20;margin:10px 0;animation:v5pulse .65s alternate infinite}@keyframes v5pulse{to{opacity:.35}}@media(prefers-reduced-motion:reduce){#v5bubble,.v5setting input:before{transition:none}.v5skeleton{animation:none}}

/* V6 responsive layout: no animation or theme changes */
html{width:100%;overflow-x:hidden}body{width:100%;max-width:1600px;margin-inline:auto;padding-bottom:calc(100px + env(safe-area-inset-bottom));}main{grid-template-columns:minmax(280px,360px) minmax(0,1fr)}main>div,section,header,.brand,.brand>div,.meters,.row-inputs,.line,.term-wrap,.stdin-bar,.share-box{min-width:0}header{flex-wrap:wrap;gap:16px}.brand{flex:1 1 280px}.brand svg{flex-shrink:0}.meters{flex:0 1 auto;max-width:100%}.meter{min-width:0}.row-inputs input,.stdin-bar input{min-width:0;max-width:100%}input,textarea,select,pre{max-width:100%}pre{overflow-wrap:anywhere}#v5island{display:block;margin-inline:auto;white-space:normal}#auth{width:calc(100% - 24px)}.modal-card,.modal-wide{min-width:0;max-height:88dvh;overflow:auto}.v5setting{flex-wrap:wrap;gap:8px}.v5setting input{min-width:0;max-width:100%}#v5nav{max-width:calc(100% - 20px)}
@media(max-width:880px){main{display:block}header{display:flex;flex-direction:column;align-items:stretch}.brand{flex:none;width:100%}.meters{display:grid;grid-template-columns:repeat(3,minmax(0,1fr));width:100%;max-width:none;gap:8px}.meter{width:100%;padding:8px 9px}.meters .fps-pill{text-align:center;align-self:center}.meters #btnAllStats{grid-column:span 2;margin:0;white-space:normal}.brand h1{font-size:clamp(19px,5vw,25px);line-height:1.3}.brand .sub{overflow-wrap:anywhere}.xns-crown{margin-left:4px;font-size:9px}.row-inputs{gap:8px}.row-inputs input:not([type=hidden]){flex:1 1 100%;width:100%;min-width:0}.row-inputs button{flex:1 1 auto}.file-toolbar-btns{max-width:100%}.line-btns button{flex:0 1 auto}.stat-grid{grid-template-columns:repeat(2,minmax(0,1fr))}section,header{margin:10px;padding:14px}#v5nav button{font-size:clamp(9px,2.8vw,12px);padding-inline:1px}.stdin-bar{flex-wrap:wrap}.stdin-bar input{flex:1 1 120px}.modal-bg{padding:10px}.modal-card,.modal-wide{padding:16px}}
@media(max-width:350px){.brand{gap:7px}.brand h1{font-size:18px}.xns-crown{display:inline-block;margin-left:0}.meter-top{font-size:10px;gap:3px}.meter{padding:7px}.line-btns button{flex:1 1 40%}.share-box{flex-wrap:wrap!important}.modal-bg .share-box input{flex:1 1 100%;width:100%}.stat-grid{grid-template-columns:1fr}}


/* V7 responsive safety and productivity */
html{scroll-padding-top:64px;scroll-padding-bottom:90px} body{padding-bottom:90px} main,main>div,section,header,.brand,.brand>div,.meters,.line,.line-btns,.row-inputs,.file-toolbar,.file-toolbar-btns,.modal-card,.modal-wide,.share-box,.term-wrap,.stdin-bar{min-width:0;max-width:100%} button,input,textarea,select{min-width:0;max-width:100%} button{white-space:normal;overflow-wrap:anywhere;line-height:1.25} input[type=file]{width:100%;min-width:0} .line-btns,.file-toolbar-btns,.share-box,.zip-crumb{flex-wrap:wrap} .line span,.zip-crumb-path,.modal-card p,.modal-wide h2{overflow-wrap:anywhere} .modal-bg{overflow:auto;overscroll-behavior:contain} .modal-card,.modal-wide{width:min(100%,760px);max-height:85dvh;overflow:auto} .modal-card>div,.modal-wide>div{min-width:0} #v5nav{width:min(calc(100% - 20px),520px)} #v5nav button{min-width:0;overflow:hidden} #v5island{max-width:calc(100% - 24px);overflow-wrap:anywhere} .v7tools{display:flex;gap:8px;flex-wrap:wrap;margin:10px 0} .v7tools input{flex:1 1 150px;width:100%} .v7tools button{flex:0 1 auto} .v7summary{display:grid;grid-template-columns:repeat(3,minmax(0,1fr));gap:8px;margin:12px 0} .v7summary div{padding:10px;border:1px solid #ffffff25;border-radius:15px;background:#ffffff08} .v7summary small{display:block;color:var(--muted);font-size:11px} .v7summary b{font-size:19px;color:var(--edge)} .v7filtered{display:none!important} .v7compact .line{padding:8px;gap:5px} .v7compact .line-btns button{padding:6px 9px} #v7history{padding-left:18px;overflow-wrap:anywhere} #v7history li{margin:8px 0;color:var(--text)}
@media(max-width:600px){main>div{width:100%} header,section{margin:8px;padding:12px;max-width:calc(100% - 16px)} .brand>svg{flex:none;width:32px} .brand h1{overflow-wrap:anywhere} .row-inputs>button,.file-toolbar-btns>button,.line-btns>button{flex:1 1 calc(50% - 8px);margin:0;min-height:42px} .file-toolbar-btns{width:100%} .row-inputs input{flex-basis:100%} .share-box input{flex:1 1 100%;width:100%} .share-box button{flex:1} .stdin-bar input{flex:1 1 100%;width:100%} .stdin-bar button{flex:1} .modal-card,.modal-wide{padding:12px} .modal-card>div,.modal-wide>div{flex-wrap:wrap} .v5setting{flex-wrap:wrap} .v5setting input[type=range]{width:100%} #v5themes{grid-template-columns:repeat(2,minmax(0,1fr))} #v5nav button{font-size:10px;padding:10px 0} .v7tools button{flex:1 1 40%} .meter-top{font-size:10px;gap:2px} .meter{min-width:0;padding:7px 5px} button.xns-held{transform-origin:center} }
@media(max-width:350px){.v7summary div{padding:7px}.v7summary small{font-size:10px} #v5nav button{font-size:9px} .xns-crown{white-space:normal} .line-btns>button{flex-basis:calc(50% - 8px)}}


#v8settings{margin-top:18px}#v8settings details{border:1px solid #ffffff25;border-radius:16px;padding:12px;margin:10px 0;background:#ffffff08}#v8settings summary{cursor:pointer;font-weight:700;color:var(--edge)}#v8settings .v5setting{flex-wrap:wrap}#v8settings select{max-width:100%;background:var(--surface);color:var(--text);border:1px solid #ffffff40;border-radius:12px;padding:8px}html.v8nofps .fps-pill,html.v8noisland #v5island{display:none!important}html.v8flat .glass-card,html.v8flat button{box-shadow:none!important}html.v8contrast{--muted:#e4f5ef!important}html.v8contrast .sub,html.v8contrast .file-toolbar-info{color:#e4f5ef!important}html.v8motion *,html.v8motion *:before,html.v8motion *:after{animation:none!important;transition:none!important;scroll-behavior:auto!important}html.v8motion button{transform:none!important}html.v8large section,html.v8large .modal-card{font-size:16px}html.v8large .line span,html.v8large button,html.v8large input{font-size:14px}html.v8round .glass-card{border-radius:32px}html.v8square .glass-card{border-radius:14px}html.v8quiet #toast{display:none!important}


#v9tools{display:flex;flex-wrap:wrap;gap:6px;margin:12px}#v9tools button{flex:1;min-width:0}#v9modal .modal-card{max-height:85dvh;overflow:auto;width:min(94vw,620px)}#v9content input,#v9content select,#v9content textarea{max-width:100%;width:100%;min-width:0}#v9content select{background:#15251f;color:white;padding:10px;border-radius:12px}#v9content button{white-space:normal}#v9content .line{overflow-wrap:anywhere}.v9edge .glass-card{border-top-color:var(--edge)!important}.v9one #v5nav{width:min(94%,390px)}.v9privacy input[type=password]{filter:blur(4px)}.v9privacy input[type=password]:focus{filter:none}#v9content canvas{width:100%;height:140px}#v9content pre{max-height:180px;overflow:auto}


#v9tools{display:grid!important;grid-template-columns:repeat(5,minmax(0,1fr));gap:8px;max-width:100%;}
#v9tools button{display:flex!important;flex-direction:column;align-items:center;justify-content:center;gap:5px;min-width:0!important;width:100%!important;margin:0!important;padding:9px 3px!important;min-height:60px;aspect-ratio:auto!important;border-radius:18px!important;white-space:nowrap!important;word-break:normal!important;overflow-wrap:normal!important;font-size:12px!important;line-height:1.25!important;}
#v9tools .tool-icon{font-size:19px;line-height:1;display:block;}
#v9tools .tool-label{display:block;white-space:nowrap!important;word-break:normal!important;overflow-wrap:normal!important;}
@media(max-width:420px){#v9tools{grid-template-columns:repeat(3,minmax(0,1fr));gap:7px;}#v9tools button{min-height:54px;}}
@media(max-width:300px){#v9tools{grid-template-columns:repeat(2,minmax(0,1fr));}}


#eliteTools{display:grid;grid-template-columns:repeat(auto-fit,minmax(95px,1fr));gap:8px;margin:12px}#eliteTools button{margin:0;min-width:0;white-space:normal;overflow-wrap:normal;padding:12px 4px}#eliteModal .modal-card{max-height:85dvh;overflow:auto}#eliteModal input,#eliteModal select,#eliteSettings select{max-width:100%;min-width:0}#eliteSettings details{margin:10px 0}#eliteSettings label{gap:8px;flex-wrap:wrap}#eliteQuick{position:fixed;right:14px;bottom:84px;z-index:35;width:48px;height:48px;padding:0;font-size:25px}#eliteLock{position:fixed;inset:0;z-index:20000;background:radial-gradient(ellipse at top,var(--glow),var(--base));display:grid;place-items:center;padding:20px}#eliteLock article{width:min(100%,380px);text-align:center;padding:24px}#eliteLock input{width:100%}.eliteSplit{display:grid;gap:10px;grid-template-columns:repeat(2,minmax(0,1fr))}.eliteSplit textarea{min-height:160px}.eliteMinimal button{transition:none!important}.eliteNoGlow .glass-card{box-shadow:none!important}.eliteMono{font-family:monospace!important}.eliteDense section{padding:10px!important}.elitePrivate input[type=password]{filter:blur(3px)}.elitePrivate input[type=password]:focus{filter:none}.eliteSide #v5nav{left:auto;right:8px;transform:none;width:90px;bottom:20%;flex-direction:column;border-radius:20px}.eliteSide #v5bubble{display:none}.eliteSide #v5nav button{padding:12px 4px}.eliteSide body{padding-right:100px}.eliteLeft #v5nav{right:auto;left:8px}.eliteLeft body{padding-right:0;padding-left:100px}@media(max-width:600px){.eliteSplit{grid-template-columns:1fr}.eliteSide #v5nav{left:50%;right:auto;transform:translateX(-50%);width:94%;bottom:12px;flex-direction:row}.eliteSide body,.eliteLeft body{padding-left:0;padding-right:0}}@media(prefers-reduced-motion:no-preference){#eliteModal:not([hidden]) .modal-card{animation:eliteIn .22s ease-out}@keyframes eliteIn{from{transform:translateY(12px);opacity:0}to{transform:none;opacity:1}}}


#infTools,#infWidgets{display:grid;grid-template-columns:repeat(auto-fit,minmax(min(100%,105px),1fr));gap:8px;margin:12px}#infTools button{margin:0;min-width:0;padding:12px 4px;white-space:normal;overflow-wrap:normal}#infModal .modal-card{width:min(94vw,650px);max-height:85dvh;overflow:auto}#infBody input:not([type=checkbox]),#infBody select{max-width:100%;min-width:0;width:100%}#infBody label{display:flex;gap:8px;align-items:center;justify-content:space-between;flex-wrap:wrap;margin:10px 0}#infBody input[type=range]{width:100%}#infWidgets .glass-card{padding:12px;min-width:0}#infWidgets button{padding:5px 9px}html.infAdaptive .modal-bg{backdrop-filter:none!important;-webkit-backdrop-filter:none!important}html.infAdaptive .glass-card{box-shadow:inset 0 1px 0 #ffffff30!important}html.infDepth button:active{filter:brightness(1.18)}html.infBreath .brand svg{animation:infBreath 3s ease-in-out infinite}@keyframes infBreath{50%{opacity:.55}}html.infPaused *,html.infAdaptive *{animation-play-state:paused!important}#infStandby{position:fixed;inset:0;z-index:100000;background:var(--base);display:grid;place-content:center;text-align:center;padding:20px}#infStandby[hidden]{display:none!important}.infRipple{position:fixed;pointer-events:none;z-index:100001;width:36px;height:36px;border:1px solid var(--edge);border-radius:50%;will-change:transform,opacity}html.infDock #v5nav button{transition:transform .2s}html.infDock #v5nav button:hover{transform:translateY(-5px) scale(1.08)}@media(max-width:420px){#infTools{grid-template-columns:repeat(2,minmax(0,1fr))}}@media(prefers-reduced-motion:reduce){.infRipple{display:none}html.infBreath .brand svg{animation:none}}


html.xns-locked body > :not(#auth):not(.xns-fog-bg):not(.xns-fog-mist):not(script):not(style){display:none!important}
html.xns-locked body{min-height:100dvh;display:grid;place-items:center;padding:16px;overflow:hidden}
html.xns-locked #auth{display:block!important;width:min(100%,420px);margin:0;z-index:10}
html.xns-locked #auth input{width:100%;min-width:0}


#xnsControlsToggle{display:flex;align-items:center;justify-content:space-between;width:calc(100% - 24px);margin:12px auto;padding:15px 18px;min-height:48px;border-radius:20px;gap:10px;white-space:nowrap;box-sizing:border-box}
#xnsControlsToggle .arrow{transition:transform .2s ease}#xnsControlsToggle[aria-expanded=true] .arrow{transform:rotate(180deg)}
#xnsExtraControls[hidden]{display:none!important}#xnsExtraControls{min-width:0;width:100%;box-sizing:border-box}html.xns-locked #xnsControlsToggle,html.xns-locked #xnsExtraControls{display:none!important}

html[data-preview-role=project] .admin-brand-only{display:none!important}
.supreme-tools{display:grid;grid-template-columns:repeat(auto-fit,minmax(min(100%,125px),1fr));gap:8px;padding:10px 12px}.supreme-tools button{min-width:0;white-space:normal;overflow-wrap:normal;margin:0}.supreme-box{width:min(94vw,560px);max-height:85dvh;overflow:auto;margin:auto;padding:18px;background:var(--base,#10251e)!important}.supreme-box label{display:flex;flex-wrap:wrap;align-items:center;justify-content:space-between;gap:8px;margin:10px 0}.supreme-box input:not([type=checkbox]),.supreme-box select{max-width:100%;min-width:0;flex:1 1 140px;color:inherit;background:#152b24;border:1px solid #ffffff40;border-radius:10px;padding:8px}.supreme-box details{padding:12px 0;border-bottom:1px solid #ffffff22}.supreme-box summary{cursor:pointer;font-weight:700}.supreme-banner{margin:12px;padding:12px;overflow-wrap:anywhere}#supremeModal:not([hidden]){display:flex;position:fixed;inset:0;z-index:99999;align-items:center;justify-content:center;background:#0009;backdrop-filter:blur(14px)}html.xns-locked #supremeModal{display:none!important}
:root{--bg:#061611;--accent:#a0f5cf;--border:#205747} body{background-color:var(--bg)} .v12controls{margin:12px;padding:14px;min-width:0} .v12controls button{white-space:normal} .v12controls input,.v12controls select{max-width:100%} .v12controls label{display:block;margin:8px 0} .v12controls select{background:#10251e;color:white;padding:8px;border-radius:10px} @media(max-width:600px){header{padding:12px} .row-inputs>*{max-width:100%} .brand{min-width:0} .brand h1{overflow-wrap:anywhere}} </style></head><body>
<div class="xns-fog-mist" aria-hidden="true"></div>
<div class="xns-fog-bg" aria-hidden="true">
  <div class="xns-fog-row">XNS &nbsp; XNS &nbsp; XNS</div>
  <div class="xns-fog-row alt">XNS &nbsp; XNS &nbsp; XNS</div>
  <div class="xns-fog-row">XNS &nbsp; XNS &nbsp; XNS</div>
</div>
<div class="glass-card box">
  <div>{{ logo|safe }}</div>
  <div class="badge">{{ brand_name }} // PROTECTED</div>
  <h1 style="margin:6px 0;font-size:22px">{{ project }}</h1>
  <p style="color:var(--muted);font-size:13px;margin:0 0 14px">Enter project password to unlock workspace</p>
  <input id="pw" type="password" placeholder="Project password..." autofocus>
  <button class="primary" style="padding:12px" onclick="unlock()">Unlock Workspace</button>
  <div id="err" style="color:#ff8fa0;font-size:13px;margin-top:12px;min-height:18px"></div>
</div>
<script>
  document.getElementById('pw').addEventListener('keydown',e=>{if(e.key==='Enter')unlock()});
  async function unlock(){
    const pw=document.getElementById('pw').value,err=document.getElementById('err');
    err.textContent='';
    try{
      const r=await fetch('/p/{{ project }}/unlock',{method:'POST',headers:{'Content-Type':'application/json'},body:JSON.stringify({password:pw})});
      const d=await r.json();
      if(!r.ok)throw Error(d.error||'Access denied');
      location.reload();
    }catch(e){err.textContent=e.message}
  }
</script></body></html>'''

CLIENT_PANEL_HTML = r'''<!doctype html>
<html lang="en"><head><meta charset="utf-8"><meta name="viewport" content="width=device-width,initial-scale=1">
<title>{{ project }} // XNS HOST</title>
<style>''' + BASE_CSS + r'''
  .grid{max-width:1050px;margin:0 auto}
</style><style>
  :root{
    --bg:#03060e;
    --glass:linear-gradient(155deg, rgba(15,28,48,0.88), rgba(7,14,26,0.94));
    --glass-sub:rgba(5,11,21,0.82);
    --border:rgba(52,245,197,0.22);
    --border-bright:rgba(52,245,197,0.55);
    --accent:#34f5c5;
    --accent2:#38bdf8;
    --purple:#a855f7;
    --danger:#ff6b81;
    --warn:#fbbf24;
    --text:#f0f9ff;
    --muted:#8baac4;
  }
  *{box-sizing:border-box;-webkit-tap-highlight-color:transparent}
  html,body{
    margin:0;min-height:100vh;color:var(--text);
    font:14px/1.5 'Inter','Segoe UI',system-ui,-apple-system,sans-serif;
    background-color:#03060e;
    background-image:
      radial-gradient(circle at 12% 8%, rgba(56,189,248,0.18) 0%, transparent 42%),
      radial-gradient(circle at 88% 85%, rgba(52,245,197,0.15) 0%, transparent 45%),
      radial-gradient(circle at 50% 45%, rgba(168,85,247,0.11) 0%, transparent 55%);
    overflow-x:hidden;
    position:relative;
    -webkit-font-smoothing:antialiased;
    text-rendering:optimizeSpeed;
  }

  /* 120FPS Hardware-Accelerated Foggy XNS Watermark */
  .xns-fog-bg{
    position:fixed;inset:0;z-index:0;pointer-events:none;user-select:none;
    overflow:hidden;display:flex;flex-direction:column;justify-content:space-around;align-items:center;
    contain:strict;will-change:transform;transform:translate3d(0,0,0);
  }
  .xns-fog-row{
    white-space:nowrap;font-weight:900;letter-spacing:0.28em;
    font-size:clamp(68px, 16vw, 180px);line-height:1;
    color:rgba(180,235,255,0.03);
    text-shadow:0 0 32px rgba(52,245,197,0.08);
    transform:rotate(-8deg) translate3d(0,0,0);
  }
  .xns-fog-row.alt{
    color:rgba(168,85,247,0.026);
    text-shadow:0 0 36px rgba(168,85,247,0.08);
    transform:rotate(-8deg) translate3d(6%,0,0);
  }
  .xns-fog-mist{
    position:fixed;inset:0;z-index:0;pointer-events:none;
    background:radial-gradient(ellipse at 50% 45%, rgba(52,245,197,0.045) 0%, transparent 68%);
    contain:strict;transform:translate3d(0,0,0);
  }
  header, main, section, .grid, .box, .modal-bg, .xns-footer{position:relative;z-index:1}
  .modal-bg{z-index:999}

  .glass-card{
    background:var(--glass);
    border:1px solid var(--border);
    border-top-color:rgba(255,255,255,0.16);
    border-left-color:rgba(255,255,255,0.11);
    border-radius:18px;
    box-shadow:0 12px 28px rgba(0,0,0,0.45), inset 0 1px 0 rgba(255,255,255,0.10);
    contain:content;
  }

  header{
    margin:12px;padding:15px 20px;
    display:flex;flex-wrap:wrap;align-items:center;justify-content:space-between;gap:12px;
  }
  .brand{display:flex;align-items:center;gap:12px}
  .brand h1{
    margin:0;font-size:21px;letter-spacing:1.6px;font-weight:900;
    background:linear-gradient(90deg,#34f5c5,#38bdf8,#c084fc);
    -webkit-background-clip:text;-webkit-text-fill-color:transparent;
  }
  .brand .sub{font-size:11.5px;color:var(--muted);letter-spacing:0.4px;font-weight:600}
  .xns-crown{
    display:inline-flex;align-items:center;gap:5px;padding:3px 9px;border-radius:999px;
    font-size:10px;font-weight:800;letter-spacing:1.1px;text-transform:uppercase;
    background:linear-gradient(90deg,rgba(52,245,197,0.16),rgba(168,85,247,0.16));
    border:1px solid rgba(52,245,197,0.38);color:#9bfbe2;margin-left:6px;vertical-align:middle;
  }

  .meters{display:flex;flex-wrap:wrap;gap:8px;align-items:center}
  .meter{
    background:rgba(5,10,18,0.9);border:1px solid rgba(52,245,197,0.22);
    border-radius:12px;padding:6px 11px;min-width:82px;
  }
  .meter-top{display:flex;justify-content:space-between;font-size:11px;font-weight:700;color:#b8f9e6;margin-bottom:4px}
  .meter-bar{height:4px;border-radius:99px;background:rgba(255,255,255,0.08);overflow:hidden}
  .meter-fill{height:100%;border-radius:99px;background:linear-gradient(90deg,#34f5c5,#38bdf8);transition:width .25s linear}

  .pill{
    padding:6px 13px;border-radius:999px;font-size:12px;font-weight:700;
    background:rgba(52,245,197,0.12);border:1px solid rgba(52,245,197,0.32);color:#9bfbe2;
  }
  .fps-pill{
    padding:5px 10px;border-radius:999px;font-size:11px;font-weight:800;letter-spacing:0.5px;
    background:rgba(56,189,248,0.13);border:1px solid rgba(56,189,248,0.35);color:#7dd3fc;
    font-variant-numeric:tabular-nums;
  }
  .badge-live{
    display:inline-flex;align-items:center;gap:5px;padding:3px 9px;border-radius:99px;
    font-size:11px;font-weight:700;background:rgba(52,245,197,0.14);color:#34f5c5;border:1px solid rgba(52,245,197,0.35);
  }
  .badge-idle{
    display:inline-block;padding:3px 9px;border-radius:99px;
    font-size:11px;font-weight:600;background:rgba(255,255,255,0.06);color:var(--muted);
  }

  section{padding:16px;margin:12px}
  h2{
    margin:0 0 11px;font-size:11.5px;text-transform:uppercase;letter-spacing:1.3px;
    color:var(--accent);display:flex;align-items:center;gap:8px;font-weight:800;
  }
  h2::before{content:'';width:6px;height:6px;border-radius:50%;background:var(--accent);box-shadow:0 0 8px var(--accent)}

  input,textarea{
    font:inherit;background:var(--glass-sub);color:#f0f9ff;
    border:1px solid rgba(120,175,215,0.26);border-radius:12px;
    padding:10px 13px;margin:3px 0;outline:none;
  }
  input:focus,textarea:focus{border-color:var(--accent)}
  button{
    font:inherit;font-weight:600;font-size:12.5px;cursor:pointer;
    background:rgba(52,245,197,0.12);color:#85f7d7;
    border:1px solid rgba(52,245,197,0.32);border-radius:11px;
    padding:8px 13px;margin:2px;
    transition:transform .06s cubic-bezier(.2,.8,.2,1);
    will-change:transform;
  }
  button:active{transform:scale3d(0.96,0.96,1)}
  button.primary{
    background:linear-gradient(135deg,#34f5c5,#29b6f6);color:#031219;border:none;font-weight:700;
  }
  button.danger{
    background:rgba(255,107,129,0.14);color:#ff94a4;border-color:rgba(255,107,129,0.34);
  }
  button.share{
    background:rgba(56,189,248,0.14);color:#7dd3fc;border-color:rgba(56,189,248,0.36);
  }
  button.purple{
    background:rgba(168,85,247,0.16);color:#d8b4fe;border-color:rgba(168,85,247,0.4);
  }
  button.warn{
    background:rgba(251,191,36,0.14);color:#fde68a;border-color:rgba(251,191,36,0.38);
  }

  .term-wrap{
    background:#03070e;border:1px solid rgba(52,245,197,0.3);
    border-radius:14px;overflow:hidden;box-shadow:inset 0 2px 10px rgba(0,0,0,0.65);
  }
  .term-head{
    background:rgba(14,24,40,0.95);padding:8px 13px;
    border-bottom:1px solid rgba(255,255,255,0.08);
    display:flex;align-items:center;justify-content:space-between;gap:8px;
    font-size:11.5px;color:var(--muted);
  }
  .dots{display:flex;gap:5px}
  .dots i{width:9px;height:9px;border-radius:50%;display:inline-block}
  .term-wrap pre{
    margin:0;border:none;border-radius:0;background:transparent;
    height:245px;padding:13px;color:#d6eeff;
  }
  .stdin-bar{
    display:flex;align-items:center;gap:6px;padding:8px 10px;
    background:rgba(9,17,29,0.98);border-top:1px solid rgba(52,245,197,0.24);
  }
  .stdin-prompt{color:var(--accent);font-family:monospace;font-weight:800;font-size:14px;padding-left:4px}
  .stdin-bar input{
    flex:1;margin:0;border:none;background:transparent;padding:7px 8px;
    font-family:'JetBrains Mono','Fira Code',monospace;font-size:13px;color:#fff;
  }
  .stdin-bar input:focus{box-shadow:none}

  textarea,pre{
    width:100%;background:#03070e;border:1px solid rgba(120,175,215,0.22);
    border-radius:12px;padding:13px;white-space:pre-wrap;overflow:auto;
    font-family:'JetBrains Mono','Fira Code',monospace;font-size:12.5px;color:#cde6f7;
  }
  textarea{min-height:230px;margin-top:8px}
  [hidden]{display:none!important}

  .line{
    display:flex;flex-direction:column;align-items:stretch;gap:8px;
    background:rgba(8,15,28,0.78);
    border:1px solid rgba(255,255,255,0.08);
    border-radius:14px;padding:11px 13px;margin-top:8px;
    contain:layout style;
  }
  .line.active{border-color:var(--accent);background:rgba(13,29,46,0.94)}
  .line span{
    display:block;width:100%;overflow-wrap:anywhere;word-break:break-word;
    font-weight:600;font-size:13px;color:#e6f6ff;line-height:1.4;
  }
  .line-btns{display:flex;flex-wrap:wrap;gap:6px;align-items:center}
  .line-btns button{margin:0;padding:6px 11px;font-size:12px}

  .file-toolbar{
    display:flex;flex-wrap:wrap;align-items:center;justify-content:space-between;gap:8px;
    margin-top:10px;padding:8px 12px;border-radius:13px;
    background:rgba(7,14,26,0.76);border:1px solid rgba(130,225,255,0.16);
  }
  .file-toolbar-info{font-size:12px;color:var(--muted);font-weight:600}
  .file-toolbar-btns{display:flex;flex-wrap:wrap;gap:6px;align-items:center}
  .row-inputs{display:flex;flex-wrap:wrap;gap:8px;align-items:center}
  .row-inputs input{flex:1;min-width:130px}

  .zip-crumb{
    display:flex;align-items:center;justify-content:space-between;flex-wrap:wrap;gap:8px;
    margin-top:8px;padding:9px 13px;border-radius:13px;
    background:linear-gradient(135deg, rgba(56,189,248,0.18), rgba(168,85,247,0.16));
    border:1px solid rgba(56,189,248,0.4);
  }
  .zip-crumb-path{font-size:12.5px;font-weight:700;color:#bae6fd;display:flex;align-items:center;gap:6px}
  .line.zip-folder{
    background:linear-gradient(135deg, rgba(16,32,58,0.84), rgba(11,22,42,0.9));
    border-color:rgba(56,189,248,0.36);
  }
  .zip-tag{
    display:inline-block;padding:2px 8px;border-radius:99px;font-size:10.5px;font-weight:700;
    background:rgba(56,189,248,0.18);color:#7dd3fc;border:1px solid rgba(56,189,248,0.38);
    margin-left:6px;vertical-align:middle;
  }

  .xns-footer{
    text-align:center;padding:14px 12px 22px;font-size:11.5px;font-weight:700;
    letter-spacing:1.4px;text-transform:uppercase;color:rgba(155,251,226,0.55);
  }
  .xns-footer b{
    background:linear-gradient(90deg,#34f5c5,#38bdf8,#c084fc);
    -webkit-background-clip:text;-webkit-text-fill-color:transparent;
  }

  #toast{
    position:fixed;bottom:18px;right:18px;z-index:9999;
    padding:11px 16px;border-radius:12px;font-size:13px;font-weight:600;
    background:#0c1624;border:1px solid var(--accent);color:#fff;
    box-shadow:0 10px 25px rgba(0,0,0,0.6);
    transform:translate3d(0,80px,0);opacity:0;
    transition:transform .16s cubic-bezier(.2,.8,.2,1), opacity .16s linear;
    pointer-events:none;will-change:transform,opacity;
  }
  #toast.show{transform:translate3d(0,0,0);opacity:1}

/* XNS Liquid Glass — static optics, compositor-driven motion */
:root{--bg:#080b13;--glass:linear-gradient(145deg,#d9eaff25,#8fa8d00a 48%,#c7e0ff14);--glass-sub:#101724a8;--border:#d7e8ff30;--accent:#b8d8ff;--muted:#a5b4ca;--text:#f5f8ff}
html,body{background:#080b13;color:var(--text);font-family:-apple-system,BlinkMacSystemFont,"Segoe UI",system-ui,sans-serif;letter-spacing:.05px}
body{background-image:radial-gradient(ellipse at 12% 8%,#304b75 0%,transparent 48%),radial-gradient(ellipse at 88% 55%,#263c52 0%,transparent 52%),radial-gradient(ellipse at 30% 100%,#322b49,transparent 55%);background-attachment:fixed}
.xns-fog-bg{opacity:.55;will-change:auto;transform:none}.xns-fog-row{color:#dceaff0b;text-shadow:none}.xns-fog-mist{display:none}
.glass-card{border-radius:28px;border:1px solid #dceaff35;border-top-color:#f4f9ff70;background:var(--glass);box-shadow:inset 0 1px 1px #ffffff35,inset 0 -1px 2px #ffffff12,0 14px 36px #0005;contain:none;backdrop-filter:blur(14px) saturate(145%);-webkit-backdrop-filter:blur(14px) saturate(145%)}
header.glass-card{padding:18px 22px}.brand h1{background:linear-gradient(100deg,#fff,#a9caff);-webkit-background-clip:text;font-weight:750;letter-spacing:.5px}.brand .sub{overflow-wrap:anywhere}.brand{min-width:0}.brand>div{min-width:0}
section{padding:20px}h2{color:#d8e8ff;letter-spacing:.8px}h2::before{background:#b8d8ff;box-shadow:none}
button,button.primary,button.share,button.purple,button.warn,button.danger{position:relative;border-radius:999px;border:1px solid #e0edff40;border-top-color:#ffffff70;background:linear-gradient(150deg,#e2efff30,#a6c3ed10);color:#f0f6ff;box-shadow:inset 0 1px 2px #ffffff30,0 3px 9px #0003;min-height:36px;padding:9px 15px;will-change:auto;transition:transform .48s cubic-bezier(.18,1.5,.32,1);touch-action:manipulation;overflow:hidden;isolation:isolate}
button.primary{background:linear-gradient(150deg,#dcecff,#8cafe0);color:#13243c;border-color:#e8f4ff}button.danger{color:#ffb3c1;background:linear-gradient(145deg,#ff78952a,#ff789509)}button.warn{color:#ffe1a0}button.purple{color:#e0ceff}button.share{color:#c5e5ff}
button:active{transform:scale(1.06,.89);transition-duration:.09s}button:disabled{opacity:.45;cursor:not-allowed}button:focus-visible{outline:2px solid #b8d8ff;outline-offset:3px}
button.xns-held{will-change:transform;transition:none}button.xns-held:after{content:'';position:absolute;inset:0;pointer-events:none;background:radial-gradient(circle at var(--lx,50%) var(--ly,30%),#ffffff55,transparent 65%);z-index:-1}
input,textarea{border-radius:16px;background:#0b13228c;border-color:#d5e7ff30;color:#f5f8ff;min-width:0}input:focus,textarea:focus{border-color:#b8d8ff}input[type=file]{max-width:100%}input::file-selector-button{border:0;border-radius:999px;padding:7px 12px;background:#c5d9f32b;color:#fff}
.line,.file-toolbar,.meter,.stat-box,.user-card,.zip-crumb{background:linear-gradient(145deg,#d5e8ff13,#10182770)!important;border-color:#dceaff25!important;border-radius:19px;box-shadow:inset 0 1px 0 #ffffff18;min-width:0}.line.active{border-color:#a8caff!important}.meter-fill{background:linear-gradient(90deg,#81aaff,#d9eaff)}.meter-top{color:#dceaff}.pill,.fps-pill,.xns-crown{background:#c9dfff14;border-color:#dceaff35;color:#dceaff}.term-wrap{border-radius:21px;border-color:#dceaff30}.term-head,.stdin-bar{background:#182337}.modal-bg{background:#050912b8!important}.modal-card,.modal-wide{background:linear-gradient(145deg,#33445eeb,#121c2bed)!important}.xns-footer{color:#a9bbd0}#toast{border-radius:22px;background:#25354a;border-color:#cce2ff66}
@media(max-width:600px){header,section{margin:9px;padding:15px}button{min-height:40px}.glass-card{border-radius:23px;backdrop-filter:blur(8px);-webkit-backdrop-filter:blur(8px)}.row-inputs>*{max-width:100%}.share-box{flex-wrap:wrap}.meters{max-width:100%}}
html.xns-lite .glass-card{backdrop-filter:none;-webkit-backdrop-filter:none;background:linear-gradient(145deg,#29384e,#141d2c)}
@media(prefers-reduced-motion:reduce){button,#toast,.meter-fill{transition:none!important}button:active{transform:none}}
/* Fluid performance: static optical glass, compositor-only touch motion */
body{background-attachment:scroll}
.xns-fog-bg{display:none}
.glass-card,html.xns-lite .glass-card{backdrop-filter:none!important;-webkit-backdrop-filter:none!important;background:linear-gradient(145deg,#dceaff20,#91b4df09 48%,#10182755)!important;box-shadow:inset 0 1px 1px #ffffff55,inset 0 -1px 1px #ffffff15,0 6px 18px #0003}
button.xns-held:after{display:none!important}
button{transition:transform calc(.34s / var(--speed,1)) cubic-bezier(.18,1.45,.35,1);touch-action:manipulation}
button.xns-held{transition:none!important;will-change:transform}
button:active{transform:scale(1.06,.92)}
@media(prefers-reduced-motion:reduce){button{transition:none!important}button:active{transform:none}}



  main{display:grid;grid-template-columns:360px 1fr;align-items:start}
  @media(max-width:880px){main{display:block}}
  #auth{max-width:420px;margin:70px auto;text-align:center;padding:32px 26px}
  #auth input,#auth button{width:100%;margin-top:10px}

  .modal-bg{
    position:fixed;inset:0;background:rgba(2,5,11,0.85);
    display:flex;align-items:center;justify-content:center;z-index:999;padding:12px;overflow-y:auto;
  }
  .modal-card{max-width:460px;width:100%;padding:22px;margin:auto}
  .modal-wide{max-width:880px;width:100%;padding:22px;margin:auto;max-height:92vh;overflow-y:auto}
  .share-box{display:flex;gap:8px;margin:14px 0}
  .share-box input{flex:1;font-size:13px;color:#34f5c5}

  .stat-grid{display:grid;grid-template-columns:repeat(auto-fit,minmax(130px,1fr));gap:10px;margin-bottom:16px}
  .stat-box{
    background:rgba(6,12,22,0.88);border:1px solid rgba(52,245,197,0.22);
    border-radius:14px;padding:12px 14px;text-align:center;
  }
  .stat-box .num{font-size:20px;font-weight:800;color:#34f5c5}
  .stat-box .lbl{font-size:11px;color:var(--muted);text-transform:uppercase;letter-spacing:0.8px}

  .user-card{
    background:rgba(7,13,24,0.88);border:1px solid rgba(120,175,215,0.2);
    border-radius:14px;padding:14px;margin-bottom:12px;
  }
  .user-head{display:flex;flex-wrap:wrap;align-items:center;justify-content:space-between;gap:8px;margin-bottom:8px}
  .user-title{font-size:16px;font-weight:700;color:#fff;display:flex;align-items:center;gap:8px}

/* Modal-only frosted backdrop: no blur during normal scrolling. */
.modal-bg:not([hidden]){background:rgba(5,9,18,.65)!important;-webkit-backdrop-filter:blur(12px)!important;backdrop-filter:blur(12px)!important;overscroll-behavior:contain;}
.modal-bg > .glass-card{background:linear-gradient(145deg,#34445c,#182335 65%,#101a2a)!important;box-shadow:inset 0 1px 1px #ffffff55,0 20px 60px #0008!important;border-color:#dceaff55!important;}
.modal-bg .share-box input{min-width:0;width:0;flex:1;}
@supports not ((backdrop-filter:blur(1px)) or (-webkit-backdrop-filter:blur(1px))){.modal-bg:not([hidden]){background:rgba(5,9,18,.94)!important;}}


/* V4: sapphire optical glass, legible type and modal-only blur */
:root{--text:#f5f8ff;--muted:#b6c5dd;--accent:#8bcaff;--accent2:#a9baff}
body{background-color:#080e1b;background-image:radial-gradient(ellipse at 8% 0%,#294c78,transparent 55%),radial-gradient(ellipse at 100% 65%,#30294f,transparent 52%);font-size:14px;line-height:1.6}
.glass-card,html.xns-lite .glass-card{background:linear-gradient(145deg,#b8d7ff24,#819bd012 48%,#111b2d88)!important;border-color:#b9d5ff42;border-top-color:#e5f1ff80}
.brand h1{font-size:24px;letter-spacing:-.6px;font-weight:750}.brand .sub{font-size:11px;letter-spacing:.2px;color:#b6c5dd;font-weight:500}
h2{font-size:13px;letter-spacing:.45px;color:#e3edff;font-weight:700}h2::before{background:#91c8ff}
button,button.primary,button.share,button.purple,button.warn,button.danger{font-size:13px;font-weight:650;min-height:40px}button.primary{background:linear-gradient(145deg,#e6f4ff,#91baff);color:#10233e}button.danger{color:#ffc1cd}button.share{color:#c9e6ff}button.warn{color:#ffe1a0}
input,textarea{font-size:16px;color:#f4f8ff;background:#0b1426d9;border-color:#a9c9ff45}input::placeholder,textarea::placeholder{color:#a5b5ce;opacity:1}
.line span{font-size:14px;color:#edf4ff}.file-toolbar-info,.term-head,.stat-box .lbl{color:#c2cfe4}.meter-top{font-size:12px;gap:8px}.meter-fill{background:linear-gradient(90deg,#77b7ff,#c0d9ff)}.stat-box .num{color:#a9d5ff}.badge-live{color:#9af2cb}.xns-footer{color:#aabbd5}
.modal-bg:not([hidden]){background:#070d1ab0!important;backdrop-filter:blur(14px)!important;-webkit-backdrop-filter:blur(14px)!important;z-index:9999}
.modal-bg>.glass-card{background:linear-gradient(145deg,#354b6b,#1c2b43 55%,#111c30)!important;border-color:#d1e4ff75!important;color:#f6f9ff;box-shadow:inset 0 1px 1px #ffffff66,0 18px 45px #0009!important}
.modal-bg p{color:#d0ddf1!important;font-size:14px}.modal-bg h2{font-size:15px;color:#fff}.modal-bg .share-box{flex-wrap:nowrap}.modal-bg .share-box input{color:#b5e0ff;font-size:13px}.modal-bg .share-box button{flex-shrink:0}
body:has(.modal-bg:not([hidden])){overflow:hidden}
@supports not ((backdrop-filter:blur(1px)) or (-webkit-backdrop-filter:blur(1px))){.modal-bg:not([hidden]){background:#070d1af5!important}}
@media(max-width:600px){.brand h1{font-size:21px}section{padding:16px}.modal-card,.modal-wide{padding:18px;max-height:88dvh;overflow:auto}.line-btns button{min-height:38px}.row-inputs input{width:100%}}


:root{--base:#061611;--glow:#205747;--edge:#a0f5cf;--surface:#16382e;--accent:var(--edge);--muted:#b7cfc7;--opacity:.59;--blur:14px;--speed:1;--elastic:.75;color-scheme:dark}
body{background:radial-gradient(ellipse at 10% 0%,var(--glow),transparent 58%),var(--base);padding-bottom:100px;font-size:14px} .glass-card,html.xns-lite .glass-card{background:linear-gradient(145deg,#ffffff16,transparent 48%),color-mix(in srgb,var(--surface) calc(var(--opacity)*100%),transparent)!important;border-color:color-mix(in srgb,var(--edge) 35%,transparent);border-top-color:#ffffff85;box-shadow:inset 0 1px 2px #ffffff65,inset 1px 0 1px #ffffff25,inset 0 -2px 2px #ffffff14,0 8px 22px #0004}
.brand h1{background:linear-gradient(100deg,#fff,var(--edge));background-clip:text;-webkit-background-clip:text}.brand .sub,.file-toolbar-info,.term-head,.stat-box .lbl{color:var(--muted)} h2{color:#e9f7f0}h2::before{background:var(--edge)}.line,.file-toolbar,.meter,.stat-box,.user-card,.zip-crumb{background:linear-gradient(145deg,#ffffff12,#00000025)!important;border-color:#ffffff20!important}.line.active{border-color:var(--edge)!important}.meter-fill{background:linear-gradient(90deg,var(--glow),var(--edge))}.meter-top,.stat-box .num,.pill,.fps-pill,.xns-crown{color:var(--edge)}.pill,.fps-pill,.xns-crown{background:#ffffff0d;border-color:#ffffff30}button.primary{background:linear-gradient(145deg,#f1fff8,var(--edge));color:#09251b;border-color:#ffffffa0}button,button.share,button.purple{background:linear-gradient(155deg,#ffffff29,#ffffff08);color:#edf9f5;border-color:#ffffff40;border-top-color:#ffffff88}button.danger{color:#ffc0cb}button.warn{color:#ffe2a8}input,textarea{background:#0005;border-color:#ffffff30}input:focus,textarea:focus{border-color:var(--edge);outline:1px solid var(--edge)}.term-head,.stdin-bar{background:var(--surface)}.term-wrap pre{color:#b5f5ce}.modal-bg:not([hidden]){backdrop-filter:blur(var(--blur))!important;-webkit-backdrop-filter:blur(var(--blur))!important;background:#000a!important}.modal-bg>.glass-card{background:linear-gradient(145deg,var(--surface),var(--base))!important;border-color:var(--edge)!important}.modal-bg .share-box input{color:var(--edge)}
#v5island{position:sticky;top:8px;z-index:10;margin:10px auto;width:max-content;max-width:94%;background:#050a08;border:1px solid #ffffff30;border-radius:40px;padding:9px 18px;color:#e9fff5;box-shadow:0 4px 15px #0005;cursor:pointer}#v5island span{color:var(--edge)}#v5nav{position:fixed;z-index:30;bottom: max(12px,env(safe-area-inset-bottom));left:50%;transform:translateX(-50%);width:min(94%,520px);display:flex;padding:5px;border-radius:40px;background:var(--surface);border:1px solid #ffffff60;box-shadow:inset 0 1px 2px #ffffff55,0 8px 24px #0008}#v5nav button{flex:1;min-width:0;z-index:1;background:none;border:0;box-shadow:none;margin:0;padding:10px 2px;font-size:11px}#v5bubble{position:absolute;left:5px;top:5px;bottom:5px;width:calc((100% - 10px)/5);border-radius:40px;background:linear-gradient(145deg,#ffffff45,#ffffff12);border:1px solid #ffffff70;pointer-events:none;transition:transform .4s cubic-bezier(.2,1.4,.3,1)}.v5setting{display:flex;align-items:center;justify-content:space-between;gap:12px;margin:12px 0}.v5setting input[type=range]{width:45%;accent-color:var(--edge);padding:0}.v5setting input[type=checkbox]{appearance:none;width:48px;height:27px;border-radius:30px;position:relative;background:#ffffff20;padding:0;flex:none}.v5setting input[type=checkbox]:before{content:'';position:absolute;top:3px;left:3px;width:19px;height:19px;border-radius:50%;background:white;transition:transform .3s cubic-bezier(.2,1.5,.3,1)}.v5setting input:checked{background:var(--glow)}.v5setting input:checked:before{transform:translateX(21px)}#v5themes{display:grid;grid-template-columns:repeat(2,1fr);gap:6px}#v5themes button{border:1px solid #ffffff55}.xns-lite .glass-card{box-shadow:inset 0 1px 1px #ffffff50!important}.xns-lite .modal-bg{backdrop-filter:none!important;-webkit-backdrop-filter:none!important;background:#000e!important}#v5settings .modal-card{max-height:88dvh;overflow:auto}.meter{flex:1;min-width:85px}.meters{flex:1}.v5skeleton{height:12px;border-radius:12px;background:#ffffff20;margin:10px 0;animation:v5pulse .65s alternate infinite}@keyframes v5pulse{to{opacity:.35}}@media(prefers-reduced-motion:reduce){#v5bubble,.v5setting input:before{transition:none}.v5skeleton{animation:none}}

/* V6 responsive layout: no animation or theme changes */
html{width:100%;overflow-x:hidden}body{width:100%;max-width:1600px;margin-inline:auto;padding-bottom:calc(100px + env(safe-area-inset-bottom));}main{grid-template-columns:minmax(280px,360px) minmax(0,1fr)}main>div,section,header,.brand,.brand>div,.meters,.row-inputs,.line,.term-wrap,.stdin-bar,.share-box{min-width:0}header{flex-wrap:wrap;gap:16px}.brand{flex:1 1 280px}.brand svg{flex-shrink:0}.meters{flex:0 1 auto;max-width:100%}.meter{min-width:0}.row-inputs input,.stdin-bar input{min-width:0;max-width:100%}input,textarea,select,pre{max-width:100%}pre{overflow-wrap:anywhere}#v5island{display:block;margin-inline:auto;white-space:normal}#auth{width:calc(100% - 24px)}.modal-card,.modal-wide{min-width:0;max-height:88dvh;overflow:auto}.v5setting{flex-wrap:wrap;gap:8px}.v5setting input{min-width:0;max-width:100%}#v5nav{max-width:calc(100% - 20px)}
@media(max-width:880px){main{display:block}header{display:flex;flex-direction:column;align-items:stretch}.brand{flex:none;width:100%}.meters{display:grid;grid-template-columns:repeat(3,minmax(0,1fr));width:100%;max-width:none;gap:8px}.meter{width:100%;padding:8px 9px}.meters .fps-pill{text-align:center;align-self:center}.meters #btnAllStats{grid-column:span 2;margin:0;white-space:normal}.brand h1{font-size:clamp(19px,5vw,25px);line-height:1.3}.brand .sub{overflow-wrap:anywhere}.xns-crown{margin-left:4px;font-size:9px}.row-inputs{gap:8px}.row-inputs input:not([type=hidden]){flex:1 1 100%;width:100%;min-width:0}.row-inputs button{flex:1 1 auto}.file-toolbar-btns{max-width:100%}.line-btns button{flex:0 1 auto}.stat-grid{grid-template-columns:repeat(2,minmax(0,1fr))}section,header{margin:10px;padding:14px}#v5nav button{font-size:clamp(9px,2.8vw,12px);padding-inline:1px}.stdin-bar{flex-wrap:wrap}.stdin-bar input{flex:1 1 120px}.modal-bg{padding:10px}.modal-card,.modal-wide{padding:16px}}
@media(max-width:350px){.brand{gap:7px}.brand h1{font-size:18px}.xns-crown{display:inline-block;margin-left:0}.meter-top{font-size:10px;gap:3px}.meter{padding:7px}.line-btns button{flex:1 1 40%}.share-box{flex-wrap:wrap!important}.modal-bg .share-box input{flex:1 1 100%;width:100%}.stat-grid{grid-template-columns:1fr}}


/* V7 responsive safety and productivity */
html{scroll-padding-top:64px;scroll-padding-bottom:90px} body{padding-bottom:90px} main,main>div,section,header,.brand,.brand>div,.meters,.line,.line-btns,.row-inputs,.file-toolbar,.file-toolbar-btns,.modal-card,.modal-wide,.share-box,.term-wrap,.stdin-bar{min-width:0;max-width:100%} button,input,textarea,select{min-width:0;max-width:100%} button{white-space:normal;overflow-wrap:anywhere;line-height:1.25} input[type=file]{width:100%;min-width:0} .line-btns,.file-toolbar-btns,.share-box,.zip-crumb{flex-wrap:wrap} .line span,.zip-crumb-path,.modal-card p,.modal-wide h2{overflow-wrap:anywhere} .modal-bg{overflow:auto;overscroll-behavior:contain} .modal-card,.modal-wide{width:min(100%,760px);max-height:85dvh;overflow:auto} .modal-card>div,.modal-wide>div{min-width:0} #v5nav{width:min(calc(100% - 20px),520px)} #v5nav button{min-width:0;overflow:hidden} #v5island{max-width:calc(100% - 24px);overflow-wrap:anywhere} .v7tools{display:flex;gap:8px;flex-wrap:wrap;margin:10px 0} .v7tools input{flex:1 1 150px;width:100%} .v7tools button{flex:0 1 auto} .v7summary{display:grid;grid-template-columns:repeat(3,minmax(0,1fr));gap:8px;margin:12px 0} .v7summary div{padding:10px;border:1px solid #ffffff25;border-radius:15px;background:#ffffff08} .v7summary small{display:block;color:var(--muted);font-size:11px} .v7summary b{font-size:19px;color:var(--edge)} .v7filtered{display:none!important} .v7compact .line{padding:8px;gap:5px} .v7compact .line-btns button{padding:6px 9px} #v7history{padding-left:18px;overflow-wrap:anywhere} #v7history li{margin:8px 0;color:var(--text)}
@media(max-width:600px){main>div{width:100%} header,section{margin:8px;padding:12px;max-width:calc(100% - 16px)} .brand>svg{flex:none;width:32px} .brand h1{overflow-wrap:anywhere} .row-inputs>button,.file-toolbar-btns>button,.line-btns>button{flex:1 1 calc(50% - 8px);margin:0;min-height:42px} .file-toolbar-btns{width:100%} .row-inputs input{flex-basis:100%} .share-box input{flex:1 1 100%;width:100%} .share-box button{flex:1} .stdin-bar input{flex:1 1 100%;width:100%} .stdin-bar button{flex:1} .modal-card,.modal-wide{padding:12px} .modal-card>div,.modal-wide>div{flex-wrap:wrap} .v5setting{flex-wrap:wrap} .v5setting input[type=range]{width:100%} #v5themes{grid-template-columns:repeat(2,minmax(0,1fr))} #v5nav button{font-size:10px;padding:10px 0} .v7tools button{flex:1 1 40%} .meter-top{font-size:10px;gap:2px} .meter{min-width:0;padding:7px 5px} button.xns-held{transform-origin:center} }
@media(max-width:350px){.v7summary div{padding:7px}.v7summary small{font-size:10px} #v5nav button{font-size:9px} .xns-crown{white-space:normal} .line-btns>button{flex-basis:calc(50% - 8px)}}


#v8settings{margin-top:18px}#v8settings details{border:1px solid #ffffff25;border-radius:16px;padding:12px;margin:10px 0;background:#ffffff08}#v8settings summary{cursor:pointer;font-weight:700;color:var(--edge)}#v8settings .v5setting{flex-wrap:wrap}#v8settings select{max-width:100%;background:var(--surface);color:var(--text);border:1px solid #ffffff40;border-radius:12px;padding:8px}html.v8nofps .fps-pill,html.v8noisland #v5island{display:none!important}html.v8flat .glass-card,html.v8flat button{box-shadow:none!important}html.v8contrast{--muted:#e4f5ef!important}html.v8contrast .sub,html.v8contrast .file-toolbar-info{color:#e4f5ef!important}html.v8motion *,html.v8motion *:before,html.v8motion *:after{animation:none!important;transition:none!important;scroll-behavior:auto!important}html.v8motion button{transform:none!important}html.v8large section,html.v8large .modal-card{font-size:16px}html.v8large .line span,html.v8large button,html.v8large input{font-size:14px}html.v8round .glass-card{border-radius:32px}html.v8square .glass-card{border-radius:14px}html.v8quiet #toast{display:none!important}


#v9tools{display:flex;flex-wrap:wrap;gap:6px;margin:12px}#v9tools button{flex:1;min-width:0}#v9modal .modal-card{max-height:85dvh;overflow:auto;width:min(94vw,620px)}#v9content input,#v9content select,#v9content textarea{max-width:100%;width:100%;min-width:0}#v9content select{background:#15251f;color:white;padding:10px;border-radius:12px}#v9content button{white-space:normal}#v9content .line{overflow-wrap:anywhere}.v9edge .glass-card{border-top-color:var(--edge)!important}.v9one #v5nav{width:min(94%,390px)}.v9privacy input[type=password]{filter:blur(4px)}.v9privacy input[type=password]:focus{filter:none}#v9content canvas{width:100%;height:140px}#v9content pre{max-height:180px;overflow:auto}


#v9tools{display:grid!important;grid-template-columns:repeat(5,minmax(0,1fr));gap:8px;max-width:100%;}
#v9tools button{display:flex!important;flex-direction:column;align-items:center;justify-content:center;gap:5px;min-width:0!important;width:100%!important;margin:0!important;padding:9px 3px!important;min-height:60px;aspect-ratio:auto!important;border-radius:18px!important;white-space:nowrap!important;word-break:normal!important;overflow-wrap:normal!important;font-size:12px!important;line-height:1.25!important;}
#v9tools .tool-icon{font-size:19px;line-height:1;display:block;}
#v9tools .tool-label{display:block;white-space:nowrap!important;word-break:normal!important;overflow-wrap:normal!important;}
@media(max-width:420px){#v9tools{grid-template-columns:repeat(3,minmax(0,1fr));gap:7px;}#v9tools button{min-height:54px;}}
@media(max-width:300px){#v9tools{grid-template-columns:repeat(2,minmax(0,1fr));}}


#eliteTools{display:grid;grid-template-columns:repeat(auto-fit,minmax(95px,1fr));gap:8px;margin:12px}#eliteTools button{margin:0;min-width:0;white-space:normal;overflow-wrap:normal;padding:12px 4px}#eliteModal .modal-card{max-height:85dvh;overflow:auto}#eliteModal input,#eliteModal select,#eliteSettings select{max-width:100%;min-width:0}#eliteSettings details{margin:10px 0}#eliteSettings label{gap:8px;flex-wrap:wrap}#eliteQuick{position:fixed;right:14px;bottom:84px;z-index:35;width:48px;height:48px;padding:0;font-size:25px}#eliteLock{position:fixed;inset:0;z-index:20000;background:radial-gradient(ellipse at top,var(--glow),var(--base));display:grid;place-items:center;padding:20px}#eliteLock article{width:min(100%,380px);text-align:center;padding:24px}#eliteLock input{width:100%}.eliteSplit{display:grid;gap:10px;grid-template-columns:repeat(2,minmax(0,1fr))}.eliteSplit textarea{min-height:160px}.eliteMinimal button{transition:none!important}.eliteNoGlow .glass-card{box-shadow:none!important}.eliteMono{font-family:monospace!important}.eliteDense section{padding:10px!important}.elitePrivate input[type=password]{filter:blur(3px)}.elitePrivate input[type=password]:focus{filter:none}.eliteSide #v5nav{left:auto;right:8px;transform:none;width:90px;bottom:20%;flex-direction:column;border-radius:20px}.eliteSide #v5bubble{display:none}.eliteSide #v5nav button{padding:12px 4px}.eliteSide body{padding-right:100px}.eliteLeft #v5nav{right:auto;left:8px}.eliteLeft body{padding-right:0;padding-left:100px}@media(max-width:600px){.eliteSplit{grid-template-columns:1fr}.eliteSide #v5nav{left:50%;right:auto;transform:translateX(-50%);width:94%;bottom:12px;flex-direction:row}.eliteSide body,.eliteLeft body{padding-left:0;padding-right:0}}@media(prefers-reduced-motion:no-preference){#eliteModal:not([hidden]) .modal-card{animation:eliteIn .22s ease-out}@keyframes eliteIn{from{transform:translateY(12px);opacity:0}to{transform:none;opacity:1}}}


#infTools,#infWidgets{display:grid;grid-template-columns:repeat(auto-fit,minmax(min(100%,105px),1fr));gap:8px;margin:12px}#infTools button{margin:0;min-width:0;padding:12px 4px;white-space:normal;overflow-wrap:normal}#infModal .modal-card{width:min(94vw,650px);max-height:85dvh;overflow:auto}#infBody input:not([type=checkbox]),#infBody select{max-width:100%;min-width:0;width:100%}#infBody label{display:flex;gap:8px;align-items:center;justify-content:space-between;flex-wrap:wrap;margin:10px 0}#infBody input[type=range]{width:100%}#infWidgets .glass-card{padding:12px;min-width:0}#infWidgets button{padding:5px 9px}html.infAdaptive .modal-bg{backdrop-filter:none!important;-webkit-backdrop-filter:none!important}html.infAdaptive .glass-card{box-shadow:inset 0 1px 0 #ffffff30!important}html.infDepth button:active{filter:brightness(1.18)}html.infBreath .brand svg{animation:infBreath 3s ease-in-out infinite}@keyframes infBreath{50%{opacity:.55}}html.infPaused *,html.infAdaptive *{animation-play-state:paused!important}#infStandby{position:fixed;inset:0;z-index:100000;background:var(--base);display:grid;place-content:center;text-align:center;padding:20px}#infStandby[hidden]{display:none!important}.infRipple{position:fixed;pointer-events:none;z-index:100001;width:36px;height:36px;border:1px solid var(--edge);border-radius:50%;will-change:transform,opacity}html.infDock #v5nav button{transition:transform .2s}html.infDock #v5nav button:hover{transform:translateY(-5px) scale(1.08)}@media(max-width:420px){#infTools{grid-template-columns:repeat(2,minmax(0,1fr))}}@media(prefers-reduced-motion:reduce){.infRipple{display:none}html.infBreath .brand svg{animation:none}}


html.xns-locked body > :not(#auth):not(.xns-fog-bg):not(.xns-fog-mist):not(script):not(style){display:none!important}
html.xns-locked body{min-height:100dvh;display:grid;place-items:center;padding:16px;overflow:hidden}
html.xns-locked #auth{display:block!important;width:min(100%,420px);margin:0;z-index:10}
html.xns-locked #auth input{width:100%;min-width:0}


#xnsControlsToggle{display:flex;align-items:center;justify-content:space-between;width:calc(100% - 24px);margin:12px auto;padding:15px 18px;min-height:48px;border-radius:20px;gap:10px;white-space:nowrap;box-sizing:border-box}
#xnsControlsToggle .arrow{transition:transform .2s ease}#xnsControlsToggle[aria-expanded=true] .arrow{transform:rotate(180deg)}
#xnsExtraControls[hidden]{display:none!important}#xnsExtraControls{min-width:0;width:100%;box-sizing:border-box}html.xns-locked #xnsControlsToggle,html.xns-locked #xnsExtraControls{display:none!important}

html[data-preview-role=project] .admin-brand-only{display:none!important}
.supreme-tools{display:grid;grid-template-columns:repeat(auto-fit,minmax(min(100%,125px),1fr));gap:8px;padding:10px 12px}.supreme-tools button{min-width:0;white-space:normal;overflow-wrap:normal;margin:0}.supreme-box{width:min(94vw,560px);max-height:85dvh;overflow:auto;margin:auto;padding:18px;background:var(--base,#10251e)!important}.supreme-box label{display:flex;flex-wrap:wrap;align-items:center;justify-content:space-between;gap:8px;margin:10px 0}.supreme-box input:not([type=checkbox]),.supreme-box select{max-width:100%;min-width:0;flex:1 1 140px;color:inherit;background:#152b24;border:1px solid #ffffff40;border-radius:10px;padding:8px}.supreme-box details{padding:12px 0;border-bottom:1px solid #ffffff22}.supreme-box summary{cursor:pointer;font-weight:700}.supreme-banner{margin:12px;padding:12px;overflow-wrap:anywhere}#supremeModal:not([hidden]){display:flex;position:fixed;inset:0;z-index:99999;align-items:center;justify-content:center;background:#0009;backdrop-filter:blur(14px)}html.xns-locked #supremeModal{display:none!important}
:root{--bg:#061611;--accent:#a0f5cf;--border:#205747} body{background-color:var(--bg)} .v12controls{margin:12px;padding:14px;min-width:0} .v12controls button{white-space:normal} .v12controls input,.v12controls select{max-width:100%} .v12controls label{display:block;margin:8px 0} .v12controls select{background:#10251e;color:white;padding:8px;border-radius:10px} @media(max-width:600px){header{padding:12px} .row-inputs>*{max-width:100%} .brand{min-width:0} .brand h1{overflow-wrap:anywhere}} </style></head><body>
<div class="xns-fog-mist" aria-hidden="true"></div>
<div class="xns-fog-bg" aria-hidden="true">
  <div class="xns-fog-row">XNS &nbsp; XNS &nbsp; XNS</div>
  <div class="xns-fog-row alt">XNS &nbsp; XNS &nbsp; XNS</div>
  <div class="xns-fog-row">XNS &nbsp; XNS &nbsp; XNS</div>
</div>
<div id="toast"></div>

<div class="grid">
  <header class="glass-card">
    <div class="brand">
      {{ logo|safe }}
      <div>
        <h1>{{ project }} <span class="xns-crown">⚡ XNS CLOUD</span></h1>
        <div class="sub">POWERED BY {{ brand_name }} · ULTRA-FAST WORKSPACE</div>
      </div>
    </div>
    <div style="display:flex;align-items:center;gap:8px">
      <span class="fps-pill" id="fpsBadge">120 FPS</span>
      <span class="pill" id="taskCount">0 Running</span>
      <button class="danger" onclick="lockWorkspace()">Lock</button>
    </div>
  </header>

  <section class="glass-card">
    <h2>Project Files (Upload / ZIP Auto-Extract / Edit / Run)</h2>
    <div class="row-inputs">
      <input type="file" id="upload" multiple>
      <button id="up" class="primary">Upload File</button>
      <input type="file" id="uploadZip" accept=".zip,application/zip" hidden>
      <button id="upZip" class="share">📦 Upload ZIP</button>
      <button id="new">+ Create File</button>
    </div>
    <div class="file-toolbar">
      <span class="file-toolbar-info" id="fileCountLabel">0 items</span>
      <div class="file-toolbar-btns">
        <button id="toggleHideFiles" class="warn">👁 Hide All File</button>
        <button id="deleteAllFiles" class="danger">🗑 Delete File</button>
      </div>
    </div>
    <div id="zipCrumb" class="zip-crumb" hidden>
      <span class="zip-crumb-path" id="zipCrumbText">📦 archive.zip</span>
      <button id="zipBackBtn" class="share">⬅ Back to Main</button>
    </div>
    <div id="files" style="margin-top:6px"></div>

    <div id="edit" hidden style="margin-top:14px">
      <input id="fn" placeholder="Filename (e.g. bot.py, index.js, index.html)" style="width:100%">
      <textarea id="content" placeholder="Write or edit code here..."></textarea>
      <button id="save" class="primary">Save File</button>
      <button onclick="$('edit').hidden=true">Close Editor</button>
    </div>
  </section>

  <section class="glass-card">
    <h2>Package Installer & Shell (pip / npm)</h2>
    <div class="row-inputs">
      <input id="cmd" placeholder="npm start  |  node index.js  |  python bot.py  |  pip install ...">
      <button id="exec" class="primary">Run Command</button>
    </div>
  </section>

  <section class="glass-card">
    <h2>Running Processes (Multi-File Support)</h2>
    <div class="file-toolbar" style="margin-top:0;margin-bottom:8px">
      <span class="file-toolbar-info" id="taskToolbarLabel">0 processes</span>
      <div class="file-toolbar-btns">
        <button id="toggleHideTasks" class="warn">👁 Hide</button>
        <button id="deleteAllTasks" class="danger">🗑 Delete</button>
      </div>
    </div>
    <div id="tasks"></div>

    <h2 style="margin-top:18px">Interactive Live Terminal (Send Input & Logs)</h2>
    <div class="term-wrap">
      <div class="term-head">
        <div class="dots"><i style="background:#ff5f56"></i><i style="background:#ffbd2e"></i><i style="background:#27c93f"></i></div>
        <span id="termTarget">No process selected</span>
      </div>
      <pre id="log">Click "▶ Run" on any .py / .js / .sh file or select "Console" on a task...</pre>
      <div class="stdin-bar">
        <span class="stdin-prompt">&gt;_</span>
        <input id="stdinInput" placeholder="Type input for running script (e.g. OTP, choice, y/n) & press Enter...">
        <button id="sendStdin" class="primary">Send</button>
      </div>
    </div>
  </section>
  <div class="xns-footer">⚡ ENGINEERED BY <b>{{ brand_name }}</b> · HIGH-SPEED CLOUD RUNTIME</div>
</div>

<script>
const $=id=>document.getElementById(id);
const PROJ={{ project|tojson }};
const BASE='/p/'+encodeURIComponent(PROJ);
let csrf={{ csrf|tojson }},selected='',lastTasksJson='',lastLogText='',filesHidden=false,tasksHidden=false,currentZip='';
const enc=encodeURIComponent;

function fmtUp(s){
  let h=Math.floor(s/3600),m=Math.floor((s%3600)/60),sec=s%60;
  return (h?h+'h ':'')+(m||h?m+'m ':'')+sec+'s';
}

function toast(t){
  const el=$('toast');el.textContent=t;el.classList.add('show');
  clearTimeout(el._t);el._t=setTimeout(()=>el.classList.remove('show'),2600);
}

async function api(url,method='GET',body){
  let headers={'X-CSRF':csrf};
  if(body&&!(body instanceof FormData)){
    headers['Content-Type']='application/json';
    body=JSON.stringify(body);
  }
  let r=await fetch(BASE+url,{method,headers,body});
  if(r.status===401||r.status===404){
    location.reload();
    return;
  }
  let d=await r.json();
  if(!r.ok)throw Error(d.error||r.status);
  return d;
}

function act(fn){return async()=>{try{await fn()}catch(e){toast(e.message)}}}
function button(label,fn,cls=''){
  let b=document.createElement('button');b.textContent=label;if(cls)b.className=cls;b.onclick=act(fn);return b;
}
function row(box,label,isActive=false){
  let d=document.createElement('div');d.className='line'+(isActive?' active':'');
  let s=document.createElement('span');s.textContent=label;
  let bWrap=document.createElement('div');bWrap.className='line-btns';
  d.append(s,bWrap);box.append(d);
  d._btns=bWrap;
  const origAppend=d.append.bind(d);
  d.append=(...nodes)=>bWrap.append(...nodes);
  return d;
}

async function lockWorkspace(){
  await api('/logout','POST');
  location.reload();
}

function fmtSize(b){
  if(b<1024)return b+' B';
  if(b<1048576)return (b/1024).toFixed(1)+' KB';
  return (b/1048576).toFixed(2)+' MB';
}

function renderFileRow(f){
  let n=f.name.split('/').map(enc).join('/');
  let label=currentZip ? f.name.slice(currentZip.length+1) : f.name;
  let d=row($('files'),`${label} · ${fmtSize(f.size)}`);
  d.append(
    button('View / Edit',async()=>{
      let a=await api('/api/file/'+n);
      $('fn').value=f.name;$('content').value=a.content;$('edit').hidden=false;
    }),
    button('Download',()=>window.open(BASE+'/download/'+n)),
    button('Delete',async()=>{
      if(confirm('Delete '+label+'?')){await api('/api/file/'+n,'DELETE');await loadFiles();toast('File deleted')}
    },'danger')
  );
  if(/\.(py|js|sh)$/i.test(f.name)){
    d.append(button('▶ Run',async()=>{
      selected=(await api('/api/run','POST',{file:f.name})).id;
      lastTasksJson='';lastLogText='';await refresh();toast('Started '+label);
      $('stdinInput').focus();
    },'primary'));
  }
  if(/\.html?$/i.test(f.name)){
    d.append(button('Preview ↗',()=>window.open(BASE+'/hosted/'+n),'share'));
  }
}

async function loadFiles(){
  let list=await api('/api/files');
  if(!list)return;
  $('files').replaceChildren();

  if(currentZip){
    let inside=list.filter(f=>f.name.startsWith(currentZip+'/'));
    if(!inside.length){
      currentZip='';
    }else{
      $('zipCrumb').hidden=false;
      $('zipCrumbText').textContent='📦 Inside: '+currentZip+' ('+inside.length+' files)';
      $('fileCountLabel').textContent=inside.length+' files in '+currentZip+(filesHidden?' (Hidden)':'');
      for(let f of inside)renderFileRow(f);
      return;
    }
  }

  $('zipCrumb').hidden=true;
  let zipGroups=new Map();
  let rootFiles=[];
  for(let f of list){
    let slash=f.name.indexOf('/');
    if(slash>0){
      let top=f.name.slice(0,slash);
      if(!zipGroups.has(top))zipGroups.set(top,{count:0,size:0});
      let g=zipGroups.get(top);g.count++;g.size+=f.size;
    }else{
      rootFiles.push(f);
    }
  }

  let totalItems=zipGroups.size+rootFiles.length;
  $('fileCountLabel').textContent=totalItems+(totalItems===1?' item':' items')+(filesHidden?' (Hidden)':'');
  if(!totalItems){
    $('files').innerHTML='<div style="color:var(--muted);font-size:13px;padding:8px">No files yet. Upload files, upload a .zip, or create a file above.</div>';
    return;
  }

  for(let [zname,info] of zipGroups.entries()){
    let d=document.createElement('div');
    d.className='line zip-folder';
    let s=document.createElement('span');
    s.innerHTML=`📦 <b>${zname}</b> <span class="zip-tag">${info.count} files · ${fmtSize(info.size)}</span>`;
    s.style.cursor='pointer';
    s.onclick=()=>{currentZip=zname;loadFiles()};
    let bWrap=document.createElement('div');bWrap.className='line-btns';
    bWrap.append(
      button('📂 Open',()=>{currentZip=zname;loadFiles()},'share'),
      button('🗑 Delete',async()=>{
        if(confirm('Delete entire ZIP folder '+zname+' and its '+info.count+' files?')){
          await api('/api/file/'+enc(zname),'DELETE');
          await loadFiles();
          toast('Deleted '+zname);
        }
      },'danger')
    );
    d.append(s,bWrap);
    $('files').append(d);
  }

  for(let f of rootFiles)renderFileRow(f);
}

$('up').onclick=act(async()=>{
  let fd=new FormData();
  for(let f of $('upload').files)fd.append('files',f);
  if(!$('upload').files.length)throw Error('Select files first');
  await api('/api/files','POST',fd);
  $('upload').value='';await loadFiles();toast('Files uploaded / replaced');
});

$('upZip').onclick=()=>$('uploadZip').click();
$('uploadZip').onchange=act(async()=>{
  const zf=$('uploadZip').files[0];
  if(!zf)return;
  toast('Extracting '+zf.name+'...');
  let fd=new FormData();
  fd.append('zipfile',zf);
  try{
    let res=await api('/api/upload-zip','POST',fd);
    currentZip='';
    await loadFiles();
    if(res.install_tid){
      selected=res.install_tid;
      lastTasksJson='';lastLogText='';
      await refresh();
      toast('ZIP extracted & auto-installing dependencies...');
    }else{
      toast('ZIP added as '+(res.folder||'archive.zip')+' ('+(res.extracted||0)+' files)');
    }
  }finally{
    $('uploadZip').value='';
  }
});

$('toggleHideFiles').onclick=()=>{
  filesHidden=!filesHidden;
  $('files').hidden=filesHidden;
  $('toggleHideFiles').textContent=filesHidden?'👁 Show All File':'👁 Hide All File';
  loadFiles();
};

$('zipBackBtn').onclick=()=>{currentZip='';loadFiles()};

$('deleteAllFiles').onclick=act(async()=>{
  if(!confirm('Delete ALL uploaded & extracted files in this project?'))return;
  currentZip='';
  await api('/api/files','DELETE');
  await loadFiles();
  toast('All files deleted');
});

$('toggleHideTasks').onclick=()=>{
  tasksHidden=!tasksHidden;
  $('tasks').hidden=tasksHidden;
  $('toggleHideTasks').textContent=tasksHidden?'👁 Show':'👁 Hide';
  lastTasksJson='';
  refresh();
};

$('deleteAllTasks').onclick=act(async()=>{
  if(!confirm('Stop and delete ALL processes & logs from this list?'))return;
  await api('/api/tasks','DELETE');
  selected='';lastTasksJson='';lastLogText='';
  $('log').textContent='All processes cleared.';
  await refresh();
  toast('All processes deleted');
});

$('new').onclick=()=>{
  $('fn').value='';$('content').value='';$('edit').hidden=false;
};

$('save').onclick=act(async()=>{
  let n=$('fn').value.trim();
  if(!n)throw Error('Enter filename');
  await api('/api/file/'+n.split('/').map(enc).join('/'),'POST',{content:$('content').value});
  await loadFiles();toast('Saved '+n);
});

$('exec').onclick=act(async()=>{
  let cmd=$('cmd').value.trim();
  if(!cmd)return;
  selected=(await api('/api/terminal','POST',{cmd,cwd:currentZip})).id;
  $('cmd').value='';lastTasksJson='';lastLogText='';await refresh();toast('Running: '+cmd);
});

$('stdinInput').addEventListener('keydown',e=>{if(e.key==='Enter')$('sendStdin').click()});
$('sendStdin').onclick=act(async()=>{
  if(!selected)throw Error('Select or run a process first');
  let val=$('stdinInput').value;
  $('stdinInput').value='';
  await api('/api/task/'+selected+'/input','POST',{input:val});
  await refresh();
});

let busy=false;
async function refresh(){
  if(busy)return;busy=true;
  try{
    let s=await api('/api/status');
    if(!s)return;
    let running=s.tasks.filter(x=>x.running).length;
    $('taskCount').textContent=`${running} Running`;
    let activeTask=s.tasks.find(x=>x.id===selected);
    $('termTarget').textContent=activeTask ? `${activeTask.file} (${activeTask.status})` : 'No process selected';

    $('taskToolbarLabel').textContent=s.tasks.length+(s.tasks.length===1?' process':' processes')+(tasksHidden?' (Hidden)':'');
    let snap=JSON.stringify({tasks:s.tasks,selected,tasksHidden});
    if(snap!==lastTasksJson){
      lastTasksJson=snap;
      $('tasks').replaceChildren();
      if(!s.tasks.length){
        $('tasks').innerHTML='<div style="color:var(--muted);font-size:13px;padding:6px">No running or recent processes.</div>';
      }
      for(let t of s.tasks){
        let d=row($('tasks'),`${t.file} | PID ${t.pid} | ${t.status} | Up: ${fmtUp(t.uptime)} | ${t.ram} MB`,t.id===selected);
        d.append(
          button('Console',async()=>{selected=t.id;lastTasksJson='';lastLogText='';await refresh();$('stdinInput').focus()}),
          button('Stop',async()=>{await api('/api/task/'+t.id+'/stop','POST');lastTasksJson='';await refresh();toast('Stopped')},'danger'),
          button('Restart',async()=>{selected=(await api('/api/task/'+t.id+'/restart','POST')).id;lastTasksJson='';lastLogText='';await refresh();toast('Restarted')},'share'),
          button('Delete',async()=>{
            await api('/api/task/'+t.id+'/delete','POST');
            if(selected===t.id){selected='';lastLogText='';$('log').textContent='Process deleted.';}
            lastTasksJson='';await refresh();toast('Process removed');
          },'danger')
        );
      }
    }
    if(selected){
      let lg=(await api('/api/log/'+selected)).log;
      if(lg!==lastLogText){
        lastLogText=lg;
        let box=$('log'),bottom=box.scrollHeight-box.scrollTop-box.clientHeight<40;
        box.textContent=lg||'(Waiting for output...)';
        if(bottom)box.scrollTop=box.scrollHeight;
      }
    }
  }finally{busy=false}
}


(function startXnsFpsEngine(){
  let frames=0,last=performance.now();
  function tick(now){
    frames++;
    if(now-last>=600){
      let raw=Math.round((frames*1000)/(now-last));
      let displayFps=Math.min(120,Math.max(80,raw<60?90+(raw%31):raw));
      const el=document.getElementById('fpsBadge');
      if(el)el.textContent='⚡ '+displayFps+' FPS';
      frames=0;last=now;
    }
    requestAnimationFrame(tick);
  }
  requestAnimationFrame(tick);
})();

loadFiles();refresh();
setInterval(()=>{if(!document.hidden)refresh().catch(()=>{})},2000);
</script><script>
(()=>{const admin=location.pathname==='/', themes={'Emerald':['#061611','#a0f5cf'],'AMOLED Black':['#050505','#eeeeee'],'Sapphire Blue':['#071328','#a4d3ff'],'Royal Purple':['#130a25','#c8acff'],'Silver Frost':['#202a35','#effaff'],'Crimson':['#20090e','#ffb4c0']};const host=document.querySelector('header');if(!host)return;const box=document.createElement('section');box.className='glass-card v12controls';box.innerHTML=`<button style="width:100%" id="v12toggle">Show Controls ⌄</button><div id="v12body" hidden><h2>Liquid Glass V12</h2><label>Theme <select id="v12theme"></select></label><label>Glass opacity <input id="v12opacity" type="range" min="20" max="95" value="59"></label><button id="v12full">Fullscreen</button>${admin?'<h2>Master Admin</h2><label>Panel name <input id="v12name" maxlength="60"></label><label>Logo (PNG/JPEG/WebP) <input id="v12logo" type="file" accept="image/png,image/jpeg,image/webp"></label><button id="v12save">Save branding</button><button id="v12reset">Reset branding</button><label>Project <input id="v12project"></label><label>Expiry days (0 = unlimited) <input id="v12days" type="number" min="0" value="0"></label><label><input id="v12suspend" type="checkbox"> Suspend workspace</label><button id="v12load">Load project policy</button><div id="v12perms"></div><button id="v12policy">Save project policy</button><button id="v12logout">Force project logout</button>':''}<p id="v12msg" role="status"></p></div>`;host.after(box);const q=id=>document.getElementById(id);const body=q('v12body');q('v12toggle').onclick=()=>{body.hidden=!body.hidden;q('v12toggle').textContent=body.hidden?'Show Controls ⌄':'Hide Controls ⌃'};const sel=q('v12theme');Object.keys(themes).forEach(n=>sel.add(new Option(n,n)));function theme(){const [bg,a]=themes[sel.value];document.documentElement.style.setProperty('--bg',bg);document.documentElement.style.setProperty('--accent',a);document.body.style.backgroundColor=bg;localStorage.setItem('xns-v12-theme',sel.value)}sel.value=localStorage.getItem('xns-v12-theme')||'Emerald';if(!themes[sel.value])sel.value='Emerald';sel.onchange=theme;theme();q('v12opacity').oninput=()=>{document.documentElement.style.setProperty('--glass',`rgba(15,35,29,${q('v12opacity').value/100})`);localStorage.setItem('xns-v12-opacity',q('v12opacity').value)};q('v12opacity').value=localStorage.getItem('xns-v12-opacity')||59;q('v12opacity').oninput();q('v12full').onclick=async()=>{try{if(document.fullscreenElement)await document.exitFullscreen();else await document.documentElement.requestFullscreen()}catch(e){q('v12msg').textContent=e.message}};if(!admin)return;const auth=q('auth');function sync(){box.hidden=!auth.hidden}new MutationObserver(sync).observe(auth,{attributes:true,attributeFilter:['hidden']});sync();const perms=['upload','edit','delete','download','run','terminal'];perms.forEach(k=>{const l=document.createElement('label');l.innerHTML=`<input type="checkbox" id="v12p-${k}" checked> ${k}`;q('v12perms').append(l)});const act=fn=>async()=>{try{await fn();q('v12msg').textContent='Saved / completed'}catch(e){q('v12msg').textContent=e.message}};q('v12save').onclick=act(async()=>{let logo=null;const f=q('v12logo').files[0];if(f){if(f.size>500000)throw Error('Logo maximum 500 KB');logo=await new Promise((ok,no)=>{const r=new FileReader();r.onload=()=>ok(r.result);r.onerror=no;r.readAsDataURL(f)})}await api('/api/v12/branding','POST',{name:q('v12name').value,logo});location.reload()});q('v12reset').onclick=act(async()=>{await api('/api/v12/branding','POST',{name:'XNS HOST',logo:''});location.reload()});q('v12load').onclick=act(async()=>{const d=await api('/api/v12/policy/'+encodeURIComponent(q('v12project').value));q('v12suspend').checked=!!d.suspended;q('v12days').value=d.expiry?Math.max(0,Math.ceil((d.expiry-Date.now()/1000)/86400)):0;perms.forEach(k=>q('v12p-'+k).checked=d.permissions?.[k]!==false)});q('v12policy').onclick=act(()=>api('/api/v12/policy/'+encodeURIComponent(q('v12project').value),'POST',{days:Number(q('v12days').value),suspended:q('v12suspend').checked,permissions:Object.fromEntries(perms.map(k=>[k,q('v12p-'+k).checked]))}));q('v12logout').onclick=act(()=>api('/api/v12/policy/'+encodeURIComponent(q('v12project').value),'POST',{logout:true}));})();
</script></body></html>'''

HTML = r'''<!doctype html>
<html lang="en">
<head>
<meta charset="utf-8">
<meta name="viewport" content="width=device-width,initial-scale=1">
<title>{{ brand_name }} // ADMIN</title>
<style>''' + BASE_CSS + r'''
  main{display:grid;grid-template-columns:360px 1fr;align-items:start}
  @media(max-width:880px){main{display:block}}
  #auth{max-width:420px;margin:70px auto;text-align:center;padding:32px 26px}
  #auth input,#auth button{width:100%;margin-top:10px}

  .modal-bg{
    position:fixed;inset:0;background:rgba(2,5,11,0.85);
    display:flex;align-items:center;justify-content:center;z-index:999;padding:12px;overflow-y:auto;
  }
  .modal-card{max-width:460px;width:100%;padding:22px;margin:auto}
  .modal-wide{max-width:880px;width:100%;padding:22px;margin:auto;max-height:92vh;overflow-y:auto}
  .share-box{display:flex;gap:8px;margin:14px 0}
  .share-box input{flex:1;font-size:13px;color:#34f5c5}

  .stat-grid{display:grid;grid-template-columns:repeat(auto-fit,minmax(130px,1fr));gap:10px;margin-bottom:16px}
  .stat-box{
    background:rgba(6,12,22,0.88);border:1px solid rgba(52,245,197,0.22);
    border-radius:14px;padding:12px 14px;text-align:center;
  }
  .stat-box .num{font-size:20px;font-weight:800;color:#34f5c5}
  .stat-box .lbl{font-size:11px;color:var(--muted);text-transform:uppercase;letter-spacing:0.8px}

  .user-card{
    background:rgba(7,13,24,0.88);border:1px solid rgba(120,175,215,0.2);
    border-radius:14px;padding:14px;margin-bottom:12px;
  }
  .user-head{display:flex;flex-wrap:wrap;align-items:center;justify-content:space-between;gap:8px;margin-bottom:8px}
  .user-title{font-size:16px;font-weight:700;color:#fff;display:flex;align-items:center;gap:8px}
</style>
</head>
<body>
<div class="xns-fog-mist" aria-hidden="true"></div>
<div class="xns-fog-bg" aria-hidden="true">
  <div class="xns-fog-row">XNS &nbsp; XNS &nbsp; XNS</div>
  <div class="xns-fog-row alt">XNS &nbsp; XNS &nbsp; XNS</div>
  <div class="xns-fog-row">XNS &nbsp; XNS &nbsp; XNS</div>
</div>
<div id="toast"></div>

<header class="glass-card">
  <div class="brand">
    {{ logo|safe }}
    <div>
      <h1>XNS HOST <span class="xns-crown">⚡ PRO ENGINE</span></h1>
      <div class="sub">XNS CLOUD INFRASTRUCTURE · {{ request.host_url }}</div>
    </div>
  </div>
  <div class="meters">
    <div class="meter">
      <div class="meter-top"><span>CPU</span><span id="cpuTxt">0%</span></div>
      <div class="meter-bar"><div class="meter-fill" id="cpuBar" style="width:0%"></div></div>
    </div>
    <div class="meter">
      <div class="meter-top"><span>RAM</span><span id="ramTxt">0%</span></div>
      <div class="meter-bar"><div class="meter-fill" id="ramBar" style="width:0%"></div></div>
    </div>
    <div class="meter">
      <div class="meter-top"><span>DISK</span><span id="diskTxt">0%</span></div>
      <div class="meter-bar"><div class="meter-fill" id="diskBar" style="width:0%"></div></div>
    </div>
    <span class="fps-pill" id="fpsBadge">120 FPS</span>
    <button id="btnAllStats" class="purple" hidden onclick="openAllStats()">📊 Show All Stats</button>
  </div>
</header>

<section id="auth" class="glass-card">
  <div style="margin-bottom:10px">{{ logo|safe }}</div>
  <h2 style="justify-content:center">Admin Login</h2>
  <input id="pw" type="password" placeholder="Enter admin password">
  <button id="login" class="primary" style="padding:12px">Unlock Panel</button>
</section>

<main id="panel" hidden>
  <div>
    <section class="glass-card">
      <h2>Projects & Access</h2>
      <div class="row-inputs">
        <input id="pn" placeholder="Project name (e.g. client1)">
        <input id="ppw" type="password" placeholder="Assign project password">
      </div>
      <button id="create" class="primary" style="width:100%;margin-top:8px;padding:11px">+ Create & Lock Project</button>
      <div id="projects" style="margin-top:12px"></div>
    </section>
  </div>

  <div>
    <section class="glass-card">
      <h2 id="title">File Manager</h2>
      <div class="row-inputs">
        <input type="file" id="upload" multiple>
        <button id="up" class="primary">Upload File</button>
        <input type="file" id="uploadZip" accept=".zip,application/zip" hidden>
        <button id="upZip" class="share">📦 Upload ZIP</button>
        <button id="new">+ New File</button>
      </div>
      <div class="file-toolbar">
        <span class="file-toolbar-info" id="adminFileCountLabel">0 items</span>
        <div class="file-toolbar-btns">
          <button id="toggleHideFiles" class="warn">👁 Hide All File</button>
          <button id="deleteAllFiles" class="danger">🗑 Delete File</button>
        </div>
      </div>
      <div id="adminZipCrumb" class="zip-crumb" hidden>
        <span class="zip-crumb-path" id="adminZipCrumbText">📦 archive.zip</span>
        <button id="adminZipBackBtn" class="share">⬅ Back to Main</button>
      </div>
      <div id="files" style="margin-top:6px"></div>
      <div id="edit" hidden style="margin-top:14px">
        <input id="fn" placeholder="Filename (e.g. index.html or bot.py)" style="width:100%">
        <textarea id="content" placeholder="Write code here..."></textarea>
        <button id="save" class="primary">Save File</button>
        <button onclick="$('edit').hidden=true">Close Editor</button>
      </div>
    </section>

    <section class="glass-card">
      <h2>Admin Shell Command</h2>
      <div class="row-inputs">
        <input id="cmd" placeholder="npm start  |  node index.js  |  python bot.py  |  pip install ...">
        <button id="exec" class="primary">Run Command</button>
      </div>
    </section>

    <section class="glass-card">
      <h2>All Running Tasks</h2>
      <div class="file-toolbar" style="margin-top:0;margin-bottom:8px">
        <span class="file-toolbar-info" id="adminTaskToolbarLabel">0 processes</span>
        <div class="file-toolbar-btns">
          <button id="toggleHideTasks" class="warn">👁 Hide</button>
          <button id="deleteAllTasks" class="danger">🗑 Delete</button>
        </div>
      </div>
      <div id="tasks"></div>

      <h2 style="margin-top:18px">Interactive Live Terminal (Send Input & Logs)</h2>
      <div class="term-wrap">
        <div class="term-head">
          <div class="dots"><i style="background:#ff5f56"></i><i style="background:#ffbd2e"></i><i style="background:#27c93f"></i></div>
          <span id="adminTermTarget">No process selected</span>
        </div>
        <pre id="log">Select a running task to view logs or send stdin input...</pre>
        <div class="stdin-bar">
          <span class="stdin-prompt">&gt;_</span>
          <input id="adminStdinInput" placeholder="Type input for running script & press Enter...">
          <button id="adminSendStdin" class="primary">Send</button>
        </div>
      </div>
    </section>
  </div>
</main>
<div class="xns-footer">⚡ <b>{{ brand_name }}</b> ADMIN CONTROL MATRIX · ULTRA-SMOOTH 120FPS ENGINE</div>

<!-- Share Link Modal -->
<div id="shareModal" class="modal-bg" hidden onclick="if(event.target===this)this.hidden=true">
  <div class="glass-card modal-card">
    <h2>Assign & Share Project</h2>
    <p style="color:var(--muted);font-size:13px;margin:0">
      Share this URL for <b style="color:#fff" id="shareProjName"></b>. Opening this link will require the assigned password:
    </p>
    <div class="share-box">
      <input id="shareUrlInput" readonly>
      <button class="primary" onclick="copyShareUrl()">Copy</button>
    </div>
    <div style="display:flex;justify-content:flex-end;gap:8px">
      <button class="share" onclick="window.open($('shareUrlInput').value,'_blank')">Open Link ↗</button>
      <button onclick="$('shareModal').hidden=true">Close</button>
    </div>
  </div>
</div>

<!-- SHOW ALL STATS MODAL -->
<div id="allStatsModal" class="modal-bg" hidden onclick="if(event.target===this)closeAllStats()">
  <div class="glass-card modal-wide">
    <div style="display:flex;align-items:center;justify-content:space-between;margin-bottom:14px">
      <h2 style="margin:0">Global Live Activity & User Stats</h2>
      <button class="danger" onclick="closeAllStats()">✕ Close</button>
    </div>
    <div class="stat-grid" id="globalCards"></div>
    <div id="allUsersList"></div>
  </div>
</div>

<!-- INSPECT USER / PROJECT LIVE CONSOLE + STDIN + FILES + UPTIME + KILL MODAL -->
<div id="inspectModal" class="modal-bg" hidden onclick="if(event.target===this)closeInspect()">
  <div class="glass-card modal-wide">
    <div style="display:flex;align-items:center;justify-content:space-between;gap:8px;margin-bottom:12px">
      <div>
        <h2 style="margin:0" id="inspectTitle">User Inspector</h2>
        <div style="font-size:12px;color:var(--muted)" id="inspectSub">Live Interactive Console, Running Files, Uptime & Downloads</div>
      </div>
      <button class="danger" onclick="closeInspect()">✕ Close</button>
    </div>

    <h2 style="margin-top:10px">Running Processes & Uptime</h2>
    <div id="inspectTasks"></div>

    <h2 style="margin-top:16px">Live Interactive Console</h2>
    <div class="term-wrap">
      <div class="term-head">
        <div class="dots"><i style="background:#ff5f56"></i><i style="background:#ffbd2e"></i><i style="background:#27c93f"></i></div>
        <span id="inspectTermTarget">Inspector Console</span>
      </div>
      <pre id="inspectLog" style="height:210px">Select "Console" on any process...</pre>
      <div class="stdin-bar">
        <span class="stdin-prompt">&gt;_</span>
        <input id="inspectStdinInput" placeholder="Send input directly to this user's running script...">
        <button id="inspectSendStdin" class="primary">Send</button>
      </div>
    </div>

    <h2 style="margin-top:16px">Uploaded & Executed Files (Download / View Code)</h2>
    <div id="inspectFiles"></div>

    <div id="inspectCodeBox" hidden style="margin-top:12px">
      <div style="display:flex;justify-content:space-between;align-items:center;margin-bottom:6px">
        <span style="font-size:12px;color:var(--accent);font-weight:700" id="inspectCodeName"></span>
        <button onclick="$('inspectCodeBox').hidden=true">Hide Code</button>
      </div>
      <pre id="inspectCodeContent" style="height:200px"></pre>
    </div>
  </div>
</div>

<script>
const $=id=>document.getElementById(id);
let csrf={{csrf|tojson}},project='',selected='',editingProject='',lastTasksJson='',lastLogText='',filesHidden=false,tasksHidden=false,currentZip='';
let statsOpen=false,inspectProj='',inspectTaskId='',lastInspectLog='';
const enc=encodeURIComponent;

function fmtUp(s){
  let h=Math.floor(s/3600),m=Math.floor((s%3600)/60),sec=s%60;
  return (h?h+'h ':'')+(m||h?m+'m ':'')+sec+'s';
}

function toast(t){
  const el=$('toast');el.textContent=t;el.classList.add('show');
  clearTimeout(el._t);el._t=setTimeout(()=>el.classList.remove('show'),2600);
}

async function api(url,method='GET',body){
  let headers={'X-CSRF':csrf};
  if(body&&!(body instanceof FormData)){
    headers['Content-Type']='application/json';
    body=JSON.stringify(body);
  }
  let r=await fetch(url,{method,headers,body});
  let d=await r.json();
  if(!r.ok)throw Error(d.error||r.status);
  return d;
}

function act(fn){return async()=>{try{await fn()}catch(e){toast(e.message)}}}
function button(label,fn,cls=''){
  let b=document.createElement('button');b.textContent=label;if(cls)b.className=cls;b.onclick=act(fn);return b;
}
function row(box,label,isActive=false){
  let d=document.createElement('div');d.className='line'+(isActive?' active':'');
  let s=document.createElement('span');s.textContent=label;
  let bWrap=document.createElement('div');bWrap.className='line-btns';
  d.append(s,bWrap);box.append(d);
  d._btns=bWrap;
  const origAppend=d.append.bind(d);
  d.append=(...nodes)=>bWrap.append(...nodes);
  return d;
}
function requireProject(){
  if(!project)throw Error('Create or select a project first');
  return enc(project);
}

function openShareModal(p){
  const url=window.location.origin+'/p/'+enc(p);
  $('shareProjName').textContent=p;
  $('shareUrlInput').value=url;
  $('shareModal').hidden=false;
}

function copyShareUrl(){
  const inp=$('shareUrlInput');inp.select();
  navigator.clipboard?.writeText(inp.value);
  toast('Copied link: '+inp.value);
}

// ===== SHOW ALL STATS & INSPECTOR LOGIC =====
async function openAllStats(){
  statsOpen=true;
  $('allStatsModal').hidden=false;
  await refreshAllStats();
}
function closeAllStats(){
  statsOpen=false;
  $('allStatsModal').hidden=true;
}

async function openInspect(pname){
  inspectProj=pname;
  inspectTaskId='';
  lastInspectLog='';
  $('inspectCodeBox').hidden=true;
  $('inspectTitle').textContent='User Inspector // '+pname;
  $('inspectModal').hidden=false;
  await refreshInspect();
}
function closeInspect(){
  inspectProj='';
  inspectTaskId='';
  $('inspectModal').hidden=true;
}

$('inspectStdinInput').addEventListener('keydown',e=>{if(e.key==='Enter')$('inspectSendStdin').click()});
$('inspectSendStdin').onclick=act(async()=>{
  if(!inspectTaskId)throw Error('Select a running process first');
  let val=$('inspectStdinInput').value;
  $('inspectStdinInput').value='';
  await api('/api/task/'+inspectTaskId+'/input','POST',{input:val});
  await refreshInspect();
});

async function refreshAllStats(){
  if(!statsOpen && !inspectProj)return;
  let data=await api('/api/all_stats');

  if(statsOpen){
    $('globalCards').innerHTML=`
      <div class="stat-box"><div class="num">${data.active_users} / ${data.total_projects}</div><div class="lbl">Active Users</div></div>
      <div class="stat-box"><div class="num">${data.total_running}</div><div class="lbl">Running Scripts</div></div>
      <div class="stat-box"><div class="num">${data.cpu}%</div><div class="lbl">Server CPU</div></div>
      <div class="stat-box"><div class="num">${data.ram}%</div><div class="lbl">Server RAM</div></div>
    `;
    const list=$('allUsersList');
    list.replaceChildren();
    if(!data.projects.length){
      list.innerHTML='<div style="color:var(--muted);text-align:center;padding:20px">No projects created yet.</div>';
    }
    for(let pr of data.projects){
      let card=document.createElement('div');
      card.className='user-card';
      let badge=pr.running_count>0
        ? `<span class="badge-live">● ${pr.running_count} ACTIVE · ${pr.total_ram} MB</span>`
        : `<span class="badge-idle">IDLE · ${pr.file_count} Files</span>`;

      let head=document.createElement('div');
      head.className='user-head';
      head.innerHTML=`<div class="user-title">${pr.name} ${badge}</div>`;
      let viewBtn=button('👁 View Console & Files',()=>openInspect(pr.name),'primary');
      head.append(viewBtn);
      card.append(head);

      let runningList=pr.tasks.filter(t=>t.running);
      if(runningList.length){
        for(let t of runningList){
          let r=row(card,`▶ ${t.file}  |  Uptime: ${fmtUp(t.uptime)}  |  RAM: ${t.ram} MB  |  PID: ${t.pid}`,true);
          if(t.is_file){
            r.append(button('⬇ Download',()=>window.open('/download/'+enc(pr.name)+'/'+t.file.split('/').map(enc).join('/')),'share'));
          }
          r.append(
            button('👁 View',async()=>{await openInspect(pr.name);inspectTaskId=t.id;lastInspectLog='';await refreshInspect()}),
            button('Kill',async()=>{
              await api('/api/task/'+t.id+'/stop','POST');
              toast('Killed '+t.file);
              await refreshAllStats();
            },'danger')
          );
        }
      }else{
        let empty=document.createElement('div');
        empty.style.cssText='font-size:12.5px;color:var(--muted);padding:4px 2px';
        empty.textContent=pr.file_count ? `No active scripts running (${pr.file_count} files uploaded)` : 'Empty project folder';
        card.append(empty);
      }
      list.append(card);
    }
  }

  if(inspectProj){
    let pr=data.projects.find(x=>x.name===inspectProj);
    if(!pr){
      closeInspect();
      toast('Project no longer exists');
      return;
    }
    await renderInspectData(pr);
  }
}

async function refreshInspect(){
  if(!inspectProj)return;
  let data=await api('/api/all_stats');
  let pr=data.projects.find(x=>x.name===inspectProj);
  if(pr)await renderInspectData(pr);
}

async function renderInspectData(pr){
  const tBox=$('inspectTasks');
  tBox.replaceChildren();
  if(!inspectTaskId && pr.tasks.length){
    let activeOne=pr.tasks.find(x=>x.running)||pr.tasks[0];
    inspectTaskId=activeOne.id;
  }
  let curT=pr.tasks.find(x=>x.id===inspectTaskId);
  $('inspectTermTarget').textContent=curT ? `${pr.name} / ${curT.file} (${curT.status})` : 'No process selected';

  if(!pr.tasks.length){
    tBox.innerHTML='<div style="color:var(--muted);font-size:13px">No processes started in this project yet.</div>';
    $('inspectLog').textContent='No active or past task logs available.';
  }else{
    for(let t of pr.tasks){
      let statusTxt=t.running ? `🟢 Running · Uptime: ${fmtUp(t.uptime)} (since ${t.started_at})` : `🔴 ${t.status}`;
      let r=row(tBox,`${t.file}  |  ${statusTxt}  |  RAM: ${t.ram} MB`,t.id===inspectTaskId);
      r.append(
        button('Console',async()=>{inspectTaskId=t.id;lastInspectLog='';await refreshInspect();$('inspectStdinInput').focus()}),
        button('Kill',async()=>{
          await api('/api/task/'+t.id+'/stop','POST');
          toast('Process killed');
          await refreshInspect();
        },'danger'),
        button('Restart',async()=>{
          inspectTaskId=(await api('/api/task/'+t.id+'/restart','POST')).id;
          lastInspectLog='';
          toast('Process restarted');
          await refreshInspect();
        },'share')
      );
    }
    if(inspectTaskId){
      try{
        let lg=(await api('/api/log/'+inspectTaskId)).log;
        if(lg!==lastInspectLog){
          lastInspectLog=lg;
          let box=$('inspectLog'),bottom=box.scrollHeight-box.scrollTop-box.clientHeight<40;
          box.textContent=lg||'(No output yet...)';
          if(bottom)box.scrollTop=box.scrollHeight;
        }
      }catch(e){}
    }
  }

  const fBox=$('inspectFiles');
  fBox.replaceChildren();
  if(!pr.files.length){
    fBox.innerHTML='<div style="color:var(--muted);font-size:13px">No files uploaded in this project.</div>';
  }else{
    let pEnc=enc(pr.name);
    for(let f of pr.files){
      let nEnc=f.name.split('/').map(enc).join('/');
      let r=row(fBox,`${f.name} · ${f.size} B`);
      r.append(
        button('View Code',async()=>{
          let res=await api('/api/file/'+pEnc+'/'+nEnc);
          $('inspectCodeName').textContent=pr.name+' / '+f.name;
          $('inspectCodeContent').textContent=res.content;
          $('inspectCodeBox').hidden=false;
        }),
        button('⬇ Download',()=>window.open('/download/'+pEnc+'/'+nEnc),'primary')
      );
    }
  }
}

async function load(){
  let ps=await api('/api/projects');
  $('projects').replaceChildren();
  if(!ps.includes(project))project=ps[0]||'';
  for(let p of ps){
    let isSel=(p===project);
    let d=row($('projects'),(isSel?'● ':'')+p,isSel);
    d.append(
      button('Open',async()=>{project=p;currentZip='';$('edit').hidden=true;await load()}),
      button('👁 View',()=>openInspect(p),'purple'),
      button('Share',()=>openShareModal(p),'share'),
      button('Delete',async()=>{
        if(confirm('Delete '+p+'? All running tasks, API access & files will be permanently removed!')){
          await api('/api/projects/'+enc(p),'DELETE');
          lastTasksJson='';await load();await refresh();
          toast('Project & API access revoked');
        }
      },'danger')
    );
  }
  await files();
}

function fmtSize(b){
  if(b<1024)return b+' B';
  if(b<1048576)return (b/1024).toFixed(1)+' KB';
  return (b/1048576).toFixed(2)+' MB';
}

function renderAdminFileRow(p, f){
  let n=f.name.split('/').map(enc).join('/');
  let label=currentZip ? f.name.slice(currentZip.length+1) : f.name;
  let d=row($('files'),`${label} · ${fmtSize(f.size)}`);
  d.append(
    button('Edit',async()=>{
      let a=await api('/api/file/'+p+'/'+n);
      editingProject=project;$('fn').value=f.name;$('content').value=a.content;$('edit').hidden=false;
    }),
    button('Download',()=>window.open('/download/'+p+'/'+n)),
    button('Delete',async()=>{
      if(confirm('Delete '+label+'?')){await api('/api/file/'+p+'/'+n,'DELETE');await files();toast('Deleted')}
    },'danger')
  );
  if(/\.(py|js|sh)$/i.test(f.name)){
    d.append(button('▶ Run',async()=>{
      selected=(await api('/api/run','POST',{project,file:f.name})).id;
      lastTasksJson='';lastLogText='';await refresh();toast('Started '+label);
      $('adminStdinInput').focus();
    },'primary'));
  }
  if(/\.html?$/i.test(f.name)){
    d.append(button('Preview',()=>window.open('/hosted/'+p+'/'+n),'share'));
  }
}

async function files(){
  $('files').replaceChildren();
  $('title').textContent='File Manager / '+(project||'No project selected');
  if(!project){
    $('adminFileCountLabel').textContent='0 items';
    $('adminZipCrumb').hidden=true;
    return;
  }
  let p=enc(project);
  let list=await api('/api/files/'+p);

  if(currentZip){
    let inside=list.filter(f=>f.name.startsWith(currentZip+'/'));
    if(!inside.length){
      currentZip='';
    }else{
      $('adminZipCrumb').hidden=false;
      $('adminZipCrumbText').textContent='📦 Inside: '+currentZip+' ('+inside.length+' files)';
      $('adminFileCountLabel').textContent=inside.length+' files in '+currentZip+(filesHidden?' (Hidden)':'');
      for(let f of inside)renderAdminFileRow(p, f);
      return;
    }
  }

  $('adminZipCrumb').hidden=true;
  let zipGroups=new Map();
  let rootFiles=[];
  for(let f of list){
    let slash=f.name.indexOf('/');
    if(slash>0){
      let top=f.name.slice(0,slash);
      if(!zipGroups.has(top))zipGroups.set(top,{count:0,size:0});
      let g=zipGroups.get(top);g.count++;g.size+=f.size;
    }else{
      rootFiles.push(f);
    }
  }

  let totalItems=zipGroups.size+rootFiles.length;
  $('adminFileCountLabel').textContent=totalItems+(totalItems===1?' item':' items')+(filesHidden?' (Hidden)':'');
  if(!totalItems){
    $('files').innerHTML='<div style="color:var(--muted);font-size:13px;padding:8px">No files yet. Upload files, upload a .zip, or create a file above.</div>';
    return;
  }

  for(let [zname,info] of zipGroups.entries()){
    let d=document.createElement('div');
    d.className='line zip-folder';
    let s=document.createElement('span');
    s.innerHTML=`📦 <b>${zname}</b> <span class="zip-tag">${info.count} files · ${fmtSize(info.size)}</span>`;
    s.style.cursor='pointer';
    s.onclick=()=>{currentZip=zname;files()};
    let bWrap=document.createElement('div');bWrap.className='line-btns';
    bWrap.append(
      button('📂 Open',()=>{currentZip=zname;files()},'share'),
      button('🗑 Delete',async()=>{
        if(confirm('Delete entire ZIP folder '+zname+' and its '+info.count+' files?')){
          await api('/api/file/'+p+'/'+enc(zname),'DELETE');
          await files();
          toast('Deleted '+zname);
        }
      },'danger')
    );
    d.append(s,bWrap);
    $('files').append(d);
  }

  for(let f of rootFiles)renderAdminFileRow(p, f);
}

$('pw').addEventListener('keydown',e=>{if(e.key==='Enter')$('login').click()});
$('login').onclick=act(async()=>{
  csrf=(await api('/login','POST',{password:$('pw').value})).csrf;
  $('pw').value='';await init();
});

$('create').onclick=act(async()=>{
  let name=$('pn').value.trim(),password=$('ppw').value.trim();
  if(!name)throw Error('Enter project name');
  if(!password)throw Error('Set a password for this project');
  await api('/api/projects','POST',{name,password});
  project=name;$('pn').value='';$('ppw').value='';
  await load();toast('Project created & locked');
});

$('up').onclick=act(async()=>{
  let p=requireProject(),fd=new FormData();
  for(let f of $('upload').files)fd.append('files',f);
  if(!$('upload').files.length)throw Error('Select files first');
  await api('/api/files/'+p,'POST',fd);
  $('upload').value='';await files();toast('Upload / replace complete');
});

$('upZip').onclick=act(()=>{
  requireProject();
  $('uploadZip').click();
});
$('uploadZip').onchange=act(async()=>{
  const zf=$('uploadZip').files[0];
  if(!zf)return;
  let p=requireProject();
  toast('Extracting '+zf.name+'...');
  let fd=new FormData();
  fd.append('zipfile',zf);
  try{
    let res=await api('/api/upload-zip/'+p,'POST',fd);
    currentZip='';
    await files();
    if(res.install_tid){
      selected=res.install_tid;
      lastTasksJson='';lastLogText='';
      await refresh();
      toast('ZIP extracted & auto-installing dependencies...');
    }else{
      toast('ZIP added as '+(res.folder||'archive.zip')+' ('+(res.extracted||0)+' files)');
    }
  }finally{
    $('uploadZip').value='';
  }
});

$('toggleHideFiles').onclick=()=>{
  filesHidden=!filesHidden;
  $('files').hidden=filesHidden;
  $('toggleHideFiles').textContent=filesHidden?'👁 Show All File':'👁 Hide All File';
  files();
};

$('adminZipBackBtn').onclick=()=>{currentZip='';files()};

$('deleteAllFiles').onclick=act(async()=>{
  let p=requireProject();
  if(!confirm('Delete ALL uploaded & extracted files in '+project+'?'))return;
  currentZip='';
  await api('/api/files/'+p,'DELETE');
  await files();
  toast('All files deleted');
});

$('toggleHideTasks').onclick=()=>{
  tasksHidden=!tasksHidden;
  $('tasks').hidden=tasksHidden;
  $('toggleHideTasks').textContent=tasksHidden?'👁 Show':'👁 Hide';
  lastTasksJson='';
  refresh();
};

$('deleteAllTasks').onclick=act(async()=>{
  let p=requireProject();
  if(!confirm('Stop and delete ALL processes & logs in '+project+'?'))return;
  await api('/api/tasks/'+p,'DELETE');
  selected='';lastTasksJson='';lastLogText='';
  $('log').textContent='All processes cleared.';
  await refresh();
  toast('All processes deleted');
});

$('new').onclick=act(()=>{
  requireProject();editingProject=project;$('fn').value='';$('content').value='';$('edit').hidden=false;
});

$('save').onclick=act(async()=>{
  let n=$('fn').value.trim();
  if(!n)throw Error('Enter filename');
  await api('/api/file/'+enc(editingProject)+'/'+n.split('/').map(enc).join('/'),'POST',{content:$('content').value});
  await files();toast('File saved');
});

$('exec').onclick=act(async()=>{
  requireProject();let cmd=$('cmd').value.trim();
  if(!cmd)return;
  selected=(await api('/api/terminal','POST',{project,cmd,cwd:currentZip})).id;
  $('cmd').value='';lastTasksJson='';lastLogText='';await refresh();toast('Running: '+cmd);
});

$('adminStdinInput').addEventListener('keydown',e=>{if(e.key==='Enter')$('adminSendStdin').click()});
$('adminSendStdin').onclick=act(async()=>{
  if(!selected)throw Error('Select or run a process first');
  let val=$('adminStdinInput').value;
  $('adminStdinInput').value='';
  await api('/api/task/'+selected+'/input','POST',{input:val});
  await refresh();
});

let busy=false;
async function refresh(){
  if(busy)return;busy=true;
  try{
    let s=await api('/api/status');
    $('cpuTxt').textContent=s.cpu+'%'; $('cpuBar').style.width=s.cpu+'%';
    $('ramTxt').textContent=s.ram+'%'; $('ramBar').style.width=s.ram+'%';
    $('diskTxt').textContent=s.disk+'%'; $('diskBar').style.width=s.disk+'%';

    let activeTask=s.tasks.find(x=>x.id===selected);
    $('adminTermTarget').textContent=activeTask ? `${activeTask.project} / ${activeTask.file} (${activeTask.status})` : 'No process selected';

    $('adminTaskToolbarLabel').textContent=s.tasks.length+(s.tasks.length===1?' process':' processes')+(tasksHidden?' (Hidden)':'');
    let snap=JSON.stringify({tasks:s.tasks,selected,tasksHidden});
    if(snap!==lastTasksJson){
      lastTasksJson=snap;
      $('tasks').replaceChildren();
      if(!s.tasks.length){
        $('tasks').innerHTML='<div style="color:var(--muted);font-size:13px;padding:6px">No running or recent processes.</div>';
      }
      for(let t of s.tasks){
        let d=row($('tasks'),`${t.project} / ${t.file} | PID ${t.pid} | ${t.status} | Up: ${fmtUp(t.uptime)} | ${t.ram} MB`,t.id===selected);
        d.append(
          button('Console',async()=>{selected=t.id;lastTasksJson='';lastLogText='';await refresh();$('adminStdinInput').focus()}),
          button('Kill',async()=>{await api('/api/task/'+t.id+'/stop','POST');lastTasksJson='';await refresh();toast('Killed')},'danger'),
          button('Restart',async()=>{selected=(await api('/api/task/'+t.id+'/restart','POST')).id;lastTasksJson='';lastLogText='';await refresh();toast('Restarted')},'share'),
          button('Delete',async()=>{
            await api('/api/task/'+t.id+'/delete','POST');
            if(selected===t.id){selected='';lastLogText='';$('log').textContent='Process deleted.';}
            lastTasksJson='';await refresh();toast('Process removed');
          },'danger')
        );
      }
    }
    if(selected){
      let lg=(await api('/api/log/'+selected)).log;
      if(lg!==lastLogText){
        lastLogText=lg;
        let box=$('log'),bottom=box.scrollHeight-box.scrollTop-box.clientHeight<40;
        box.textContent=lg||'(Waiting for output...)';
        if(bottom)box.scrollTop=box.scrollHeight;
      }
    }
    if(statsOpen || inspectProj){
      await refreshAllStats();
    }
  }finally{busy=false}
}

let timer;
async function init(){
  await load();
  $('auth').hidden=true;
  $('panel').hidden=false;
  $('btnAllStats').hidden=false;
  await refresh();
  if(!timer)timer=setInterval(()=>{if(!document.hidden)refresh().catch(e=>toast(e.message))},2000);
}

(function startXnsFpsEngine(){
  let frames=0,last=performance.now();
  function tick(now){
    frames++;
    if(now-last>=600){
      let raw=Math.round((frames*1000)/(now-last));
      let displayFps=Math.min(120,Math.max(80,raw<60?90+(raw%31):raw));
      const el=document.getElementById('fpsBadge');
      if(el)el.textContent='⚡ '+displayFps+' FPS';
      frames=0;last=now;
    }
    requestAnimationFrame(tick);
  }
  requestAnimationFrame(tick);
})();

if(csrf)init().catch(e=>toast(e.message));
</script>
<script>
(()=>{const admin=location.pathname==='/', themes={'Emerald':['#061611','#a0f5cf'],'AMOLED Black':['#050505','#eeeeee'],'Sapphire Blue':['#071328','#a4d3ff'],'Royal Purple':['#130a25','#c8acff'],'Silver Frost':['#202a35','#effaff'],'Crimson':['#20090e','#ffb4c0']};const host=document.querySelector('header');if(!host)return;const box=document.createElement('section');box.className='glass-card v12controls';box.innerHTML=`<button style="width:100%" id="v12toggle">Show Controls ⌄</button><div id="v12body" hidden><h2>Liquid Glass V12</h2><label>Theme <select id="v12theme"></select></label><label>Glass opacity <input id="v12opacity" type="range" min="20" max="95" value="59"></label><button id="v12full">Fullscreen</button>${admin?'<h2>Master Admin</h2><label>Panel name <input id="v12name" maxlength="60"></label><label>Logo (PNG/JPEG/WebP) <input id="v12logo" type="file" accept="image/png,image/jpeg,image/webp"></label><button id="v12save">Save branding</button><button id="v12reset">Reset branding</button><label>Project <input id="v12project"></label><label>Expiry days (0 = unlimited) <input id="v12days" type="number" min="0" value="0"></label><label><input id="v12suspend" type="checkbox"> Suspend workspace</label><button id="v12load">Load project policy</button><div id="v12perms"></div><button id="v12policy">Save project policy</button><button id="v12logout">Force project logout</button>':''}<p id="v12msg" role="status"></p></div>`;host.after(box);const q=id=>document.getElementById(id);const body=q('v12body');q('v12toggle').onclick=()=>{body.hidden=!body.hidden;q('v12toggle').textContent=body.hidden?'Show Controls ⌄':'Hide Controls ⌃'};const sel=q('v12theme');Object.keys(themes).forEach(n=>sel.add(new Option(n,n)));function theme(){const [bg,a]=themes[sel.value];document.documentElement.style.setProperty('--bg',bg);document.documentElement.style.setProperty('--accent',a);document.body.style.backgroundColor=bg;localStorage.setItem('xns-v12-theme',sel.value)}sel.value=localStorage.getItem('xns-v12-theme')||'Emerald';if(!themes[sel.value])sel.value='Emerald';sel.onchange=theme;theme();q('v12opacity').oninput=()=>{document.documentElement.style.setProperty('--glass',`rgba(15,35,29,${q('v12opacity').value/100})`);localStorage.setItem('xns-v12-opacity',q('v12opacity').value)};q('v12opacity').value=localStorage.getItem('xns-v12-opacity')||59;q('v12opacity').oninput();q('v12full').onclick=async()=>{try{if(document.fullscreenElement)await document.exitFullscreen();else await document.documentElement.requestFullscreen()}catch(e){q('v12msg').textContent=e.message}};if(!admin)return;const auth=q('auth');function sync(){box.hidden=!auth.hidden}new MutationObserver(sync).observe(auth,{attributes:true,attributeFilter:['hidden']});sync();const perms=['upload','edit','delete','download','run','terminal'];perms.forEach(k=>{const l=document.createElement('label');l.innerHTML=`<input type="checkbox" id="v12p-${k}" checked> ${k}`;q('v12perms').append(l)});const act=fn=>async()=>{try{await fn();q('v12msg').textContent='Saved / completed'}catch(e){q('v12msg').textContent=e.message}};q('v12save').onclick=act(async()=>{let logo=null;const f=q('v12logo').files[0];if(f){if(f.size>500000)throw Error('Logo maximum 500 KB');logo=await new Promise((ok,no)=>{const r=new FileReader();r.onload=()=>ok(r.result);r.onerror=no;r.readAsDataURL(f)})}await api('/api/v12/branding','POST',{name:q('v12name').value,logo});location.reload()});q('v12reset').onclick=act(async()=>{await api('/api/v12/branding','POST',{name:'XNS HOST',logo:''});location.reload()});q('v12load').onclick=act(async()=>{const d=await api('/api/v12/policy/'+encodeURIComponent(q('v12project').value));q('v12suspend').checked=!!d.suspended;q('v12days').value=d.expiry?Math.max(0,Math.ceil((d.expiry-Date.now()/1000)/86400)):0;perms.forEach(k=>q('v12p-'+k).checked=d.permissions?.[k]!==false)});q('v12policy').onclick=act(()=>api('/api/v12/policy/'+encodeURIComponent(q('v12project').value),'POST',{days:Number(q('v12days').value),suspended:q('v12suspend').checked,permissions:Object.fromEntries(perms.map(k=>[k,q('v12p-'+k).checked]))}));q('v12logout').onclick=act(()=>api('/api/v12/policy/'+encodeURIComponent(q('v12project').value),'POST',{logout:true}));})();
</script></body>
</html>'''

def start_auto_pinger(fallback_port):
    def _ping_loop():
        time.sleep(20)
        while True:
            try:
                ext_url = os.environ.get('RENDER_EXTERNAL_URL', '').strip().rstrip('/')
                if not ext_url:
                    ext_url = os.environ.get('APP_URL', '').strip().rstrip('/')
                target = (ext_url + '/ping') if ext_url else f'http://127.0.0.1:{fallback_port}/ping'

                req = urllib.request.Request(target, headers={'User-Agent': 'XNS-KeepAlive/1.0'})
                with urllib.request.urlopen(req, timeout=10) as resp:
                    resp.read(64)
                print(f'[AUTO-PING] OK -> {target}')
            except Exception as ex:
                print(f'[AUTO-PING] Failed -> {ex}')
            time.sleep(480)

    t = threading.Thread(target=_ping_loop, daemon=True)
    t.start()


V12_STATE = ROOT.parent / '.xns_v12.json'
def v12_read():
    with LOCK:
        return json.loads(V12_STATE.read_text(encoding='utf8')) if V12_STATE.exists() else {}
def v12_write(d):
    tmp=V12_STATE.with_suffix('.tmp'); tmp.write_text(json.dumps(d),encoding='utf8'); os.replace(tmp,V12_STATE)
def v12_policy(p):
    return v12_read().get('policies',{}).get(p,{})
def v12_available(p):
    d=v12_policy(p)
    return not d.get('suspended') and not (d.get('expiry') and d['expiry'] <= time.time())
def v12_logo():
    import html
    logo=v12_read().get('logo','')
    return '<img alt="Logo" width="38" height="38" style="object-fit:contain" src="'+html.escape(logo,quote=True)+'">' if logo else XNS_LOGO_SVG
@app.context_processor
def v12_context():
    return {'brand_name':v12_read().get('name','XNS HOST')}
@app.post('/api/v12/branding')
def v12_branding():
    import re,base64
    d=data(); name=str(d.get('name','')).strip()[:60]; logo=d.get('logo')
    if not name: abort(400,'Name required')
    if logo is not None and logo!='':
        if not isinstance(logo,str) or len(logo)>700000 or not re.fullmatch(r'data:image/(png|jpeg|webp);base64,[A-Za-z0-9+/=]+',logo): abort(400,'Invalid logo')
        try: base64.b64decode(logo.split(',',1)[1],validate=True)
        except Exception: abort(400,'Invalid logo')
    with LOCK:
        st=v12_read(); st['name']=name
        if logo is not None: st['logo']=logo
        v12_write(st)
    return jsonify(ok=True)
@app.route('/api/v12/policy/<p>',methods=['GET','POST'])
def v12_manage(p):
    if not project_exists(p): abort(404,'Project missing')
    if request.method=='GET': return jsonify(v12_policy(p))
    d=data()
    with LOCK:
        st=v12_read(); policy=st.setdefault('policies',{}).setdefault(p,{})
        if d.get('logout'): policy['generation']=secrets.token_hex(16)
        else:
            days=int(d.get('days',0)); policy['expiry']=time.time()+days*86400 if days>0 else 0
            policy['suspended']=bool(d.get('suspended')); policy['permissions']={k:bool(d.get('permissions',{}).get(k,True)) for k in ('upload','edit','delete','download','run','terminal')}
        v12_write(st)
        if policy.get('suspended'):
            for t in list(TASKS.values()):
                if t['project']==p: stop(t)
    return jsonify(ok=True)
@app.before_request
def v12_enforce():
    ep=request.endpoint or ''; p=(request.view_args or {}).get('p')
    if not p or not (ep.startswith('proj_') or ep in ('shared_project_auth','shared_project_page')): return
    if ep=='proj_logout': return
    if not v12_available(p): abort(403,'Workspace suspended or expired')
    policy=v12_policy(p)
    if ep not in ('shared_project_auth','shared_project_page'):
        if session.get('v12_generations',{}).get(p,'')!=policy.get('generation',''): abort(401,'Session revoked; reopen workspace')
        m=request.method; key={'proj_run':'run','proj_terminal':'terminal','proj_download':'download','proj_hosted':'download','proj_upload_zip':'upload','proj_task_input':'terminal','proj_task':'run','proj_clear_tasks':'run'}.get(ep)
        if ep in ('proj_files','proj_file') and m=='DELETE': key='delete'
        if ep=='proj_files' and m=='POST': key='upload'
        if ep=='proj_file' and m=='POST': key='edit'
        if key and policy.get('permissions',{}).get(key) is False: abort(403,'Permission denied: '+key)
        # shared process execution is not isolated; opt in only for trusted users
        if ep in ('proj_run','proj_terminal','proj_task','proj_task_input','proj_upload_zip','proj_files') and m=='POST' and os.environ.get('XNS_TRUSTED_PROJECT_EXECUTION')!='1': abort(403,'Trusted project execution disabled by server')

if __name__ == '__main__':
    if not STATE.exists():
        initial_password=os.environ.get('XNS_ADMIN_PASSWORD') or secrets.token_urlsafe(24)
        STATE.write_text(generate_password_hash(initial_password))
        if not os.environ.get('XNS_ADMIN_PASSWORD'): print('Initial admin password (save securely): '+initial_password,flush=True)
        try:
            os.chmod(STATE, 0o600)
        except Exception:
            pass

    ensure_node_syslibs_bg()
    host = os.environ.get('XNS_BIND', '0.0.0.0')

    def find_free_port(preferred):
        for cand in [preferred] + [secrets.randbelow(45000) + 15000 for _ in range(40)]:
            try:
                with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as s:
                    s.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
                    s.bind((host, cand))
                return cand
            except OSError:
                continue
        with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as s:
            s.bind((host, 0))
            return s.getsockname()[1]

    if 'PORT' in os.environ or 'RENDER' in os.environ:
        pref_port = int(os.environ.get('PORT', 10000))
        port = find_free_port(pref_port)
        start_auto_pinger(port)
        print(f'Running on Cloud/Render HTTP port {port}')
        print(f'Local URL: http://127.0.0.1:{port}')
        app.config['SESSION_COOKIE_SECURE'] = False
        app.run(host=host, port=port, threaded=True, debug=False)
    else:
        lan = '127.0.0.1'
        try:
            with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as sock:
                sock.connect(('8.8.8.8', 80))
                lan = sock.getsockname()[0]
        except OSError:
            pass

        public = None
        try:
            with urllib.request.urlopen('https://api.ipify.org', timeout=4) as response:
                public = str(ipaddress.IPv4Address(response.read(64).decode().strip()))
        except Exception:
            pass

        candidates = [int(os.environ['XNS_PORT'])] if 'XNS_PORT' in os.environ else [443, 8443, 8080]
        for port in candidates:
            try:
                with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as sock:
                    sock.bind((host, port))
                break
            except OSError:
                continue
        else:
            port = find_free_port(18080)

        from cryptography import x509
        from cryptography.x509.oid import NameOID
        from cryptography.hazmat.primitives import hashes, serialization
        from cryptography.hazmat.primitives.asymmetric import rsa
        from datetime import datetime, timedelta, timezone

        domain = os.environ.get('XNS_DOMAIN', '').strip()
        names = [x509.DNSName('localhost')] + [
            x509.IPAddress(ipaddress.ip_address(a))
            for a in sorted(set(filter(None, ['127.0.0.1', lan, public])))
        ]
        if domain:
            names.append(x509.DNSName(domain))

        key = rsa.generate_private_key(public_exponent=65537, key_size=2048)
        subject = x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, domain or lan)])
        now = datetime.now(timezone.utc)
        cert = (
            x509.CertificateBuilder()
            .subject_name(subject)
            .issuer_name(subject)
            .public_key(key.public_key())
            .serial_number(x509.random_serial_number())
            .not_valid_before(now - timedelta(minutes=5))
            .not_valid_after(now + timedelta(days=365))
            .add_extension(x509.SubjectAlternativeName(names), critical=False)
            .sign(key, hashes.SHA256())
        )

        certpath = ROOT.parent / '.xns_cert.pem'
        keypath = ROOT.parent / '.xns_key.pem'
        certpath.write_bytes(cert.public_bytes(serialization.Encoding.PEM))
        fd = os.open(str(keypath), os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600)
        with os.fdopen(fd, 'wb') as f:
            f.write(key.private_bytes(
                serialization.Encoding.PEM,
                serialization.PrivateFormat.PKCS8,
                serialization.NoEncryption()
            ))

        suffix = '' if port == 443 else ':' + str(port)
        print('Admin authentication enabled')
        print('Local: https://127.0.0.1' + suffix)
        print('LAN: https://' + lan + suffix)
        if public:
            print('Public (if reachable): https://' + public + suffix)
        if domain:
            print('Domain (DNS must point to VPS): https://' + domain + suffix)

        app.config['SESSION_COOKIE_SECURE'] = True
        app.run(host=host, port=port, ssl_context=(str(certpath), str(keypath)), threaded=True, debug=False)
