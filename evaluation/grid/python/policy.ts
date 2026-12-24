/**
 * Classes that are not a single source-to-sink flow: authorization, request forgery, tokens, cookies, logging,
 * mass assignment, uploads, cross-origin headers, templates, secrets, cryptography, transport and configuration.
 * Every entry pairs unsafe variants with safe ones that differ only in the protection.
 */
import { namer, seeded, type GridCase } from './generate';

type Files = Record<string, string>;
type Namer = (prefix?: string) => string;
/** `[variant id, expected, files]` */
type Variant = [string, boolean, (n: Namer) => Files];
interface Group { id: string; cwes: string[]; variants: Variant[] }

const src = (...lines: string[]) => lines.join('\n') + '\n';
const pascal = (name: string) => name.replace(/(^|_)(\w)/g, (_, __, c: string) => c.toUpperCase());

const flask = (n: Namer, body: string[], opts: { imports?: string[]; top?: string[]; deco?: string[]; param?: string } = {}): Files => {
  const app = n();
  return {
    'app.py': src('from flask import Flask, request, make_response, abort, session', 'import os', ...(opts.imports ?? []), '', `${app} = Flask(__name__)`, ...(opts.top ?? []), '', '',
      `@${app}.route("/${n()}${opts.param ? `/<int:${opts.param}>` : ''}", methods=["GET", "POST"])`, ...(opts.deco ?? []), `def ${n()}(${opts.param ?? ''}):`, ...body.map((l) => `    ${l}`)),
  };
};

// ── Object-level authorization ──────────────────────────────────────────────

const flaskRecord = (lookup: (M: string, id: string) => string[], opts: { deco?: (n: Namer) => { top: string[]; deco: string[] } } = {}) => (n: Namer): Files => {
  const M = pascal(n());
  const id = n();
  const extra = opts.deco?.(n) ?? { top: [], deco: ['@login_required'] };
  const files = flask(n, lookup(M, id), {
    imports: ['from flask_login import login_required, current_user', 'from models import ' + M],
    top: extra.top, deco: extra.deco, param: id,
  });
  files['models.py'] = src('from flask_sqlalchemy import SQLAlchemy', 'db = SQLAlchemy()', '', `class ${M}(db.Model):`, '    id = db.Column(db.Integer, primary_key=True)', '    user_id = db.Column(db.Integer)', '    body = db.Column(db.Text)');
  return files;
};

const guardDecorator = (n: Namer) => {
  const d = n();
  return {
    top: ['', `def ${d}(fn):`, '    @wraps(fn)', '    def inner(*args, **kwargs):', '        if not current_user.is_admin:', '            abort(403)', '        return fn(*args, **kwargs)', '    return inner', 'from functools import wraps'],
    deco: ['@login_required', `@${d}`],
  };
};

const djangoRecord = (lookup: (M: string, id: string) => string[], deco: string[] = ['@login_required']) => (n: Namer): Files => {
  const M = pascal(n());
  const id = n();
  const view = n();
  return {
    'shop/models.py': src('from django.db import models', 'from django.conf import settings', '', `class ${M}(models.Model):`, '    owner = models.ForeignKey(settings.AUTH_USER_MODEL, on_delete=models.CASCADE)', '    body = models.TextField()'),
    'shop/views.py': src('from django.contrib.auth.decorators import login_required, permission_required', 'from django.http import HttpResponse, Http404', 'from django.shortcuts import get_object_or_404', `from .models import ${M}`, '', ...deco, `def ${view}(request, ${id}):`, ...lookup(M, id).map((l) => `    ${l}`)),
    'shop/urls.py': src('from django.urls import path', 'from . import views', '', `urlpatterns = [path("${n()}/<int:${id}>/", views.${view})]`),
  };
};

const fastapiRecord = (lookup: (M: string, id: string) => string[]) => (n: Namer): Files => {
  const M = pascal(n());
  const id = n();
  return {
    'main.py': src('from fastapi import FastAPI, Depends, HTTPException', 'from sqlalchemy.orm import Session', 'from deps import get_db, get_current_user', `from models import ${M}`, '', 'app = FastAPI()', '',
      `@app.get("/${n()}/{${id}}")`, `def ${n()}(${id}: int, db: Session = Depends(get_db), user=Depends(get_current_user)):`, ...lookup(M, id).map((l) => `    ${l}`)),
    'models.py': src('from sqlalchemy import Column, Integer, String', 'from sqlalchemy.orm import declarative_base', 'Base = declarative_base()', '', `class ${M}(Base):`, '    __tablename__ = "t"', '    id = Column(Integer, primary_key=True)', '    owner_id = Column(Integer)', '    body = Column(String)'),
    'deps.py': src('def get_db():', '    yield None', '', 'def get_current_user():', '    return None'),
  };
};

const AUTHZ: Group = {
  id: 'authz', cwes: ['CWE-639', 'CWE-862', 'CWE-863', 'CWE-284', 'CWE-285'],
  variants: [
    ['flask-get-by-id', true, flaskRecord((M, id) => [`row = ${M}.query.get(${id})`, 'return {"body": row.body}'])],
    ['flask-filter-by-id', true, flaskRecord((M, id) => [`row = ${M}.query.filter_by(id=${id}).first_or_404()`, 'return {"body": row.body}'])],
    ['flask-login-check-only', true, flaskRecord((M, id) => [`row = ${M}.query.get_or_404(${id})`, 'if not current_user.is_authenticated:', '    abort(403)', 'return {"body": row.body}'])],
    ['flask-owner-compare', false, flaskRecord((M, id) => [`row = ${M}.query.get_or_404(${id})`, 'if row.user_id != current_user.id:', '    abort(403)', 'return {"body": row.body}'])],
    ['flask-owner-filter', false, flaskRecord((M, id) => [`row = ${M}.query.filter_by(id=${id}, user_id=current_user.id).first_or_404()`, 'return {"body": row.body}'])],
    ['flask-owner-helper', false, (n) => {
      const helper = n();
      const files = flaskRecord((M, id) => [`row = ${M}.query.get_or_404(${id})`, `${helper}(row)`, 'return {"body": row.body}'])(n);
      files['app.py'] += src('', `def ${helper}(item):`, '    if item.user_id != current_user.id:', '        abort(403)');
      return files;
    }],
    ['flask-role-decorator', false, flaskRecord((M, id) => [`row = ${M}.query.get_or_404(${id})`, 'return {"body": row.body}'], { deco: guardDecorator })],
    ['flask-inline-role', false, flaskRecord((M, id) => ['if not current_user.is_admin:', '    abort(403)', `row = ${M}.query.get_or_404(${id})`, 'return {"body": row.body}'])],
    ['django-get-by-id', true, djangoRecord((M, id) => [`row = ${M}.objects.get(pk=${id})`, 'return HttpResponse(row.body, content_type="text/plain")'])],
    ['django-404-by-id', true, djangoRecord((M, id) => [`row = get_object_or_404(${M}, pk=${id})`, 'return HttpResponse(row.body, content_type="text/plain")'])],
    ['django-owner-kwarg', false, djangoRecord((M, id) => [`row = get_object_or_404(${M}, pk=${id}, owner=request.user)`, 'return HttpResponse(row.body, content_type="text/plain")'])],
    ['django-owner-compare', false, djangoRecord((M, id) => [`row = get_object_or_404(${M}, pk=${id})`, 'if row.owner != request.user:', '    raise Http404', 'return HttpResponse(row.body, content_type="text/plain")'])],
    ['django-permission', false, djangoRecord((M, id) => [`row = get_object_or_404(${M}, pk=${id})`, 'return HttpResponse(row.body, content_type="text/plain")'], ['@permission_required("shop.view_all", raise_exception=True)'])],
    ['fastapi-by-id', true, fastapiRecord((M, id) => [`row = db.query(${M}).filter(${M}.id == ${id}).first()`, 'return {"body": row.body}'])],
    ['fastapi-owner-filter', false, fastapiRecord((M, id) => [`row = db.query(${M}).filter(${M}.id == ${id}, ${M}.owner_id == user.id).first()`, 'return {"body": row.body}'])],
    ['fastapi-owner-compare', false, fastapiRecord((M, id) => [`row = db.query(${M}).filter(${M}.id == ${id}).first()`, 'if row.owner_id != user.id:', '    raise HTTPException(status_code=403)', 'return {"body": row.body}'])],
    ['fastapi-owner-second-filter', false, fastapiRecord((M, id) => [`found = db.query(${M}).filter(${M}.id == ${id})`, `row = found.filter(${M}.owner_id == user.id).first()`, 'return {"body": row.body}'])],
  ],
};

// ── Blueprint-wide authentication ───────────────────────────────────────────

const blueprint = (guard: boolean) => (n: Namer): Files => {
  const bp = n();
  const M = pascal(n());
  const id = n();
  return {
    'api/__init__.py': src('from flask import Blueprint', '', `${bp} = Blueprint("${n()}", __name__)`, '', 'from . import auth, items'),
    'api/auth.py': src('from flask import abort', 'from flask_login import current_user', `from . import ${bp}`, '', ...(guard
      ? [`@${bp}.before_request`, 'def check():', '    if not current_user.is_authenticated or not current_user.is_admin:', '        abort(403)']
      : [`@${bp}.after_request`, 'def stamp(response):', '    return response'])),
    'api/items.py': src(`from . import ${bp}`, 'from .models import ' + M, '', `@${bp}.route("/${n()}/<int:${id}>", methods=["DELETE"])`, `def ${n()}(${id}):`, `    row = ${M}.query.get_or_404(${id})`, '    row.delete()', '    return "", 204'),
    'api/models.py': src('from flask_sqlalchemy import SQLAlchemy', 'db = SQLAlchemy()', '', `class ${M}(db.Model):`, '    id = db.Column(db.Integer, primary_key=True)', '    user_id = db.Column(db.Integer)'),
  };
};
AUTHZ.variants.push(['flask-blueprint-open', true, blueprint(false)], ['flask-blueprint-guarded', false, blueprint(true)]);

// ── Mass assignment ─────────────────────────────────────────────────────────

const MASS: Group = {
  id: 'massassign', cwes: ['CWE-915', 'CWE-269'],
  variants: [
    ['ctor-kwargs', true, (n) => { const M = pascal(n()); return flask(n, [`db.session.add(${M}(**request.get_json()))`, 'db.session.commit()', 'return "ok"'], { imports: [`from models import db, ${M}`] }); }],
    ['setattr-loop', true, (n) => flask(n, ['for key, value in request.get_json().items():', '    setattr(current_user, key, value)', 'db.session.commit()', 'return "ok"'], { imports: ['from models import db', 'from flask_login import current_user'] })],
    ['setattr-allowlisted', false, (n) => { const A = n().toUpperCase(); return flask(n, ['for key, value in request.get_json().items():', `    if key in ${A}:`, '        setattr(current_user, key, value)', 'db.session.commit()', 'return "ok"'], { imports: ['from models import db', 'from flask_login import current_user'], top: [`${A} = {"nickname", "bio"}`] }); }],
    ['setattr-skip-guard', false, (n) => { const A = n().toUpperCase(); return flask(n, ['for key, value in request.get_json().items():', `    if key not in ${A}:`, '        continue', '    setattr(current_user, key, value)', 'db.session.commit()', 'return "ok"'], { imports: ['from models import db', 'from flask_login import current_user'], top: [`${A} = ("nickname", "bio")`] }); }],
    ['ctor-named-fields', false, (n) => { const M = pascal(n()); return flask(n, ['data = request.get_json()', `db.session.add(${M}(title=data["title"], body=data["body"]))`, 'db.session.commit()', 'return "ok"'], { imports: [`from models import db, ${M}`] }); }],
    ['ctor-filtered-kwargs', false, (n) => { const M = pascal(n()); return flask(n, ['data = {k: v for k, v in request.get_json().items() if k in ("title", "body")}', `db.session.add(${M}(**data))`, 'db.session.commit()', 'return "ok"'], { imports: [`from models import db, ${M}`] }); }],
    ['update-all', true, (n) => { const M = pascal(n()); return flask(n, [`${M}.query.filter_by(id=current_user.id).update(request.get_json())`, 'return "ok"'], { imports: [`from models import ${M}`, 'from flask_login import current_user'] }); }],
    ['privileged-field', true, (n) => flask(n, ['current_user.is_admin = request.form.get("is_admin")', 'db.session.commit()', 'return "ok"'], { imports: ['from models import db', 'from flask_login import current_user'] })],
    ['privileged-constant', false, (n) => flask(n, ['current_user.is_admin = False', 'db.session.commit()', 'return "ok"'], { imports: ['from models import db', 'from flask_login import current_user'] })],
  ],
};

// ── Cross-site request forgery ──────────────────────────────────────────────

const djangoView = (deco: string[]) => (n: Namer): Files => {
  const view = n();
  return {
    'web/views.py': src('from django.contrib.auth.decorators import login_required', 'from django.views.decorators.csrf import csrf_exempt, csrf_protect', 'from django.http import HttpResponse', '', ...deco, `def ${view}(request):`, '    request.user.email = request.POST["email"]', '    request.user.save()', '    return HttpResponse("ok")'),
    'web/urls.py': src('from django.urls import path', 'from . import views', `urlpatterns = [path("${n()}/", views.${view})]`),
  };
};
const settings = (lines: string[]) => (): Files => ({ 'site_conf/settings.py': src('import os', 'INSTALLED_APPS = ["django.contrib.auth", "django.contrib.sessions"]', ...lines) });
const MIDDLEWARE = (items: string[]) => `MIDDLEWARE = [${items.map((i) => `"${i}"`).join(', ')}]`;

const CSRF: Group = {
  id: 'csrf', cwes: ['CWE-352'],
  variants: [
    ['django-exempt', true, djangoView(['@csrf_exempt', '@login_required'])],
    ['django-protected', false, djangoView(['@login_required'])],
    ['django-explicit-protect', false, djangoView(['@csrf_protect', '@login_required'])],
    ['django-no-middleware', true, settings([MIDDLEWARE(['django.contrib.sessions.middleware.SessionMiddleware', 'django.contrib.auth.middleware.AuthenticationMiddleware'])])],
    ['django-middleware', false, settings([MIDDLEWARE(['django.contrib.sessions.middleware.SessionMiddleware', 'django.middleware.csrf.CsrfViewMiddleware'])])],
    ['flask-wtf-disabled', true, (n) => flask(n, ['return "ok"'], { top: ['app_config = None', 'class Config:', '    WTF_CSRF_ENABLED = False'] })],
    ['flask-wtf-enabled', false, (n) => flask(n, ['return "ok"'], { top: ['class Config:', '    WTF_CSRF_ENABLED = True'] })],
    ['tornado-off', true, () => ({ 'server.py': src('import tornado.web', 'application = tornado.web.Application([], xsrf_cookies=False, cookie_secret=None)') })],
    ['tornado-on', false, () => ({ 'server.py': src('import tornado.web', 'application = tornado.web.Application([], xsrf_cookies=True)') })],
  ],
};

// ── Tokens ──────────────────────────────────────────────────────────────────

const token = (decode: string[], top: string[] = []) => (n: Namer): Files =>
  flask(n, ['raw = request.headers.get("Authorization", "")', ...decode, 'return {"sub": claims["sub"]}'], { imports: ['import jwt'], top: ['KEY = os.environ["SIGNING_KEY"]', ...top] });

const JWT: Group = {
  id: 'jwt', cwes: ['CWE-347', 'CWE-345', 'CWE-327', 'CWE-287'],
  variants: [
    ['unverified-option', true, token(['claims = jwt.decode(raw, options={"verify_signature": False})'])],
    ['unverified-option-variable', true, token(['opts = {"verify_signature": False}', 'claims = jwt.decode(raw, KEY, algorithms=["HS256"], options=opts)'])],
    ['verify-false', true, token(['claims = jwt.decode(raw, verify=False)'])],
    ['none-algorithm', true, token(['claims = jwt.decode(raw, KEY, algorithms=["HS256", "none"])'])],
    ['algorithm-from-header', true, token(['header = jwt.get_unverified_header(raw)', 'claims = jwt.decode(raw, KEY, algorithms=[header["alg"]])'])],
    ['verified', false, token(['claims = jwt.decode(raw, KEY, algorithms=["HS256"])'])],
    ['verified-constant', false, token(['claims = jwt.decode(raw, KEY, algorithms=ALGS)'], ['ALGS = ["RS256"]'])],
    ['verified-options', false, token(['claims = jwt.decode(raw, KEY, algorithms=["HS256"], options={"require": ["exp"], "verify_signature": True})'])],
    ['header-for-key-id', false, token(['header = jwt.get_unverified_header(raw)', 'claims = jwt.decode(raw, KEYS[header["kid"]], algorithms=["RS256"])'], ['KEYS = {}'])],
  ],
};

// ── Cookies ─────────────────────────────────────────────────────────────────

const cookie = (call: (n: Namer) => string[], top: string[] = []) => (n: Namer): Files =>
  flask(n, ['resp = make_response("ok")', ...call(n), 'return resp'], { imports: ['import secrets'], top });

const COOKIES: Group = {
  id: 'cookie', cwes: ['CWE-614', 'CWE-1004', 'CWE-1275', 'CWE-315'],
  variants: [
    ['bare-session', true, cookie(() => ['resp.set_cookie("session_id", secrets.token_hex())'])],
    ['flags-off', true, cookie(() => ['resp.set_cookie("auth_token", secrets.token_hex(), secure=False, httponly=False)'])],
    ['flags-on', false, cookie(() => ['resp.set_cookie("session_id", secrets.token_hex(), secure=True, httponly=True, samesite="Lax")'])],
    ['flags-from-dict', false, cookie(() => ['resp.set_cookie("session_id", secrets.token_hex(), **FLAGS)'], ['FLAGS = {"secure": True, "httponly": True, "samesite": "Strict"}'])],
    ['flags-from-config', false, cookie(() => ['resp.set_cookie("session_id", secrets.token_hex(), secure=SECURE, httponly=True, samesite="Lax")'], ['SECURE = os.environ.get("ENV") == "prod"'])],
    ['cleared', false, cookie(() => ['resp.set_cookie("session_id", "", expires=0)'])],
    ['deleted', false, cookie(() => ['resp.delete_cookie("session_id")'])],
    ['django-settings-off', true, settings(['SESSION_COOKIE_SECURE = False', 'SESSION_COOKIE_HTTPONLY = False'])],
    ['django-settings-on', false, settings(['SESSION_COOKIE_SECURE = True', 'SESSION_COOKIE_HTTPONLY = True', 'CSRF_COOKIE_SECURE = True'])],
  ],
};

// ── Secrets in logs ─────────────────────────────────────────────────────────

const logs = (stmt: string[]) => (n: Namer): Files =>
  flask(n, ['password = request.form["password"]', 'username = request.form["username"]', ...stmt, 'return "ok"'], { imports: ['import logging'] });

const LOGGING: Group = {
  id: 'logging', cwes: ['CWE-532', 'CWE-312'],
  variants: [
    ['password-args', true, logs(['logging.info("login %s %s", username, password)'])],
    ['password-fstring', true, logs(['logging.debug(f"password={password}")'])],
    ['password-print', true, logs(['print("credentials", username, password)'])],
    ['password-stripped', true, logs(['logging.warning("bad password: " + password.strip())'])],
    ['username-only', false, logs(['logging.info("login failed for user id %s", len(username))'])],
    ['password-length', false, logs(['logging.info("password length %d", len(password))'])],
    ['masked', false, logs(['logging.info("password=%s", "*" * len(password))'])],
    ['constant-message', false, logs(['logging.info("password reset requested")'])],
  ],
};

// ── Uploads ─────────────────────────────────────────────────────────────────

const upload = (stmt: string[], top: string[] = []) => (n: Namer): Files =>
  flask(n, ['item = request.files["doc"]', ...stmt, 'return "ok"'], { imports: ['import uuid', 'from werkzeug.utils import secure_filename'], top: ['ROOT = "/srv/uploads"', ...top] });
const EXT = ['EXTENSIONS = {".png", ".jpg"}'];

const UPLOAD: Group = {
  id: 'upload', cwes: ['CWE-434', 'CWE-22'],
  variants: [
    ['client-name', true, upload(['item.save(os.path.join(ROOT, item.filename))'])],
    ['client-name-variable', true, upload(['target = item.filename', 'item.save(f"{ROOT}/{target}")'])],
    ['partial-replace', true, upload(['target = item.filename.replace("../", "")', 'item.save(os.path.join(ROOT, target))'])],
    ['sanitised-and-checked', false, upload(['target = secure_filename(item.filename)', 'if os.path.splitext(target)[1].lower() not in EXTENSIONS:', '    abort(400)', 'item.save(os.path.join(ROOT, target))'], EXT)],
    ['random-name-checked', false, upload(['suffix = os.path.splitext(item.filename)[1].lower()', 'if suffix not in EXTENSIONS:', '    abort(400)', 'item.save(os.path.join(ROOT, uuid.uuid4().hex + suffix))'], EXT)],
    ['random-name-fixed-suffix', false, upload(['item.save(os.path.join(ROOT, uuid.uuid4().hex + ".bin"))'])],
    ['helper-check', false, (n) => {
      const ok = n();
      return upload([`if not ${ok}(item.filename):`, '    abort(400)', 'item.save(os.path.join(ROOT, secure_filename(item.filename)))'], [...EXT, '', `def ${ok}(name):`, '    return "." in name and "." + name.rsplit(".", 1)[1].lower() in EXTENSIONS'])(n);
    }],
  ],
};

// ── Cross-origin headers ────────────────────────────────────────────────────

const fastapiCors = (args: string, top: string[] = []) => (): Files => ({
  'main.py': src('from fastapi import FastAPI', 'from fastapi.middleware.cors import CORSMiddleware', '', 'app = FastAPI()', ...top, `app.add_middleware(CORSMiddleware, ${args})`),
});
const originEcho = (lines: string[]) => (n: Namer): Files =>
  flask(n, ['resp = make_response("ok")', 'origin = request.headers.get("Origin")', ...lines, 'return resp'], { top: ['ORIGINS = {"https://app.example.com"}'] });

const CORS: Group = {
  id: 'cors', cwes: ['CWE-942', 'CWE-346'],
  variants: [
    ['flask-star-credentials', true, (n) => flask(n, ['return "ok"'], { imports: ['from flask_cors import CORS'], top: ['CORS(globals().get("app"), origins="*", supports_credentials=True)'] })],
    ['fastapi-star-credentials', true, fastapiCors('allow_origins=["*"], allow_credentials=True')],
    ['fastapi-regex-any', true, fastapiCors('allow_origin_regex=".*", allow_credentials=True')],
    ['fastapi-listed', false, fastapiCors('allow_origins=["https://app.example.com"], allow_credentials=True')],
    ['fastapi-star-no-credentials', false, fastapiCors('allow_origins=["*"], allow_credentials=False')],
    ['django-all-with-credentials', true, settings(['CORS_ORIGIN_ALLOW_ALL = True', 'CORS_ALLOW_CREDENTIALS = True'])],
    ['django-listed', false, settings(['CORS_ALLOWED_ORIGINS = ["https://app.example.com"]', 'CORS_ALLOW_CREDENTIALS = True'])],
    ['echo-origin', true, originEcho(['resp.headers["Access-Control-Allow-Origin"] = origin', 'resp.headers["Access-Control-Allow-Credentials"] = "true"'])],
    ['echo-listed-origin', false, originEcho(['if origin in ORIGINS:', '    resp.headers["Access-Control-Allow-Origin"] = origin', '    resp.headers["Access-Control-Allow-Credentials"] = "true"'])],
  ],
};

// ── Templates ───────────────────────────────────────────────────────────────

const jinja = (markup: string, value = 'request.args.get("q")', imports: string[] = []) => (n: Namer): Files => {
  const page = `${n()}.html`;
  const name = n();
  const files = flask(n, [`return render_template("${page}", ${name}=${value})`], { imports: ['from flask import render_template', ...imports] });
  files[`templates/${page}`] = src('<html><body>', markup.replace(/NAME/g, name), '</body></html>');
  return files;
};
const django = (markup: string) => (n: Namer): Files => {
  const page = `${n()}.html`;
  const name = n();
  const view = n();
  return {
    'web/views.py': src('from django.shortcuts import render', '', `def ${view}(request):`, `    return render(request, "${page}", {"${name}": request.GET.get("q")})`),
    'web/urls.py': src('from django.urls import path', 'from . import views', `urlpatterns = [path("${n()}/", views.${view})]`),
    [`web/templates/${page}`]: src('<html><body>', markup.replace(/NAME/g, name), '</body></html>'),
  };
};

const TEMPLATES: Group = {
  id: 'template', cwes: ['CWE-79'],
  variants: [
    ['jinja-safe-filter', true, jinja('<p>{{ NAME|safe }}</p>')],
    ['jinja-autoescape-off', true, jinja('{% autoescape false %}<p>{{ NAME }}</p>{% endautoescape %}')],
    ['jinja-unquoted-attribute', true, jinja('<input value={{ NAME }}>')],
    ['jinja-script-context', true, jinja('<script>var x = "{{ NAME|safe }}";</script>')],
    ['jinja-markup-source', true, jinja('<p>{{ NAME }}</p>', 'Markup(request.args.get("q"))', ['from markupsafe import Markup'])],
    ['jinja-escaped', false, jinja('<p>{{ NAME }}</p>')],
    ['jinja-escaped-attribute', false, jinja('<input value="{{ NAME }}">')],
    ['jinja-tojson', false, jinja('<script>var x = {{ NAME|tojson }};</script>')],
    ['jinja-escape-then-safe', false, jinja('<p>{{ NAME|e|safe }}</p>')],
    ['jinja-sanitised-safe', false, jinja('<p>{{ NAME|safe }}</p>', 'bleach.clean(request.args.get("q"))', ['import bleach'])],
    ['jinja-constant-safe', false, jinja('<p>{{ NAME|safe }}</p>', '"<b>welcome</b>"')],
    ['jinja-integer-safe', false, jinja('<p>{{ NAME|safe }}</p>', 'int(request.args.get("q", 0))')],
    ['django-safe-filter', true, django('<p>{{ NAME|safe }}</p>')],
    ['django-autoescape-off', true, django('{% autoescape off %}<p>{{ NAME }}</p>{% endautoescape %}')],
    ['django-escaped', false, django('<p>{{ NAME }}</p>')],
    ['django-escaped-attribute', false, django('<input value="{{ NAME }}">')],
    ['django-escaped-link', false, django('<a href="/items/{{ NAME }}">open</a>')],
    ['django-json-script', false, django('{{ NAME|json_script:"data" }}')],
  ],
};

// ── Secrets and cryptography ────────────────────────────────────────────────

const module_ = (lines: string[]) => (n: Namer): Files => ({ [`${n()}.py`]: src(...lines) });

const SECRETS: Group = {
  id: 'secret', cwes: ['CWE-798', 'CWE-321', 'CWE-547'],
  variants: [
    ['env-fallback', true, module_(['import os', 'SECRET_KEY = os.environ.get("SECRET_KEY", "k9d2-hard-coded-fallback")'])],
    ['literal-signing-key', true, module_(['import jwt', '', 'def issue(claims):', '    return jwt.encode(claims, "Zq7!pL2x9vB4", algorithm="HS256")'])],
    ['flask-secret', true, (n) => flask(n, ['return "ok"'], { top: ['SECRET_KEY = "Zq7pL2x9vB4mN8"'] })],
    ['env-required', false, module_(['import os', 'SECRET_KEY = os.environ["SECRET_KEY"]'])],
    ['env-empty-fallback', false, module_(['import os', 'API_TOKEN = os.environ.get("API_TOKEN", "")'])],
    ['generated', false, module_(['import os, secrets', 'SECRET_KEY = os.environ.get("SECRET_KEY") or secrets.token_hex(32)'])],
    ['field-name-constant', false, module_(['PASSWORD_FIELD = "password"', 'TOKEN_HEADER = "X-Auth-Token"', 'SECRET_KEY_ENV = "APP_SECRET_KEY"'])],
    ['placeholder-comparison', false, module_(['def check(token):', '    if token == "":', '        return False', '    return True'])],
  ],
};

const CRYPTO: Group = {
  id: 'crypto', cwes: ['CWE-327', 'CWE-328', 'CWE-916', 'CWE-326', 'CWE-759', 'CWE-256'],
  variants: [
    ['md5-password', true, module_(['import hashlib', '', 'def store(password):', '    return hashlib.md5(password.encode()).hexdigest()'])],
    ['sha1-password', true, module_(['import hashlib', '', 'def digest(user_password, salt):', '    return hashlib.sha1((salt + user_password).encode()).hexdigest()'])],
    ['new-md5-password', true, module_(['import hashlib', '', 'def digest(password):', '    return hashlib.new("md5", password.encode()).digest()'])],
    ['ecb', true, module_(['from Crypto.Cipher import AES', '', 'def seal(key, data):', '    return AES.new(key, AES.MODE_ECB).encrypt(data)'])],
    ['des', true, module_(['from Crypto.Cipher import DES', '', 'def seal(key, data):', '    return DES.new(key, DES.MODE_CBC).encrypt(data)'])],
    ['scrypt', false, module_(['import hashlib, os', '', 'def store(password):', '    return hashlib.scrypt(password.encode(), salt=os.urandom(16), n=16384, r=8, p=1)'])],
    ['file-checksum', false, module_(['import hashlib', '', 'def checksum(path):', '    with open(path, "rb") as handle:', '        return hashlib.md5(handle.read()).hexdigest()'])],
    ['not-for-security', false, module_(['import hashlib', '', 'def cache_key(url):', '    return hashlib.md5(url.encode(), usedforsecurity=False).hexdigest()'])],
    ['gcm', false, module_(['from Crypto.Cipher import AES', '', 'def seal(key, data):', '    return AES.new(key, AES.MODE_GCM).encrypt_and_digest(data)'])],
    ['password-checksum-of-policy', false, module_(['import hashlib', '', 'def password_policy_version(policy_text):', '    return hashlib.sha256(policy_text.encode()).hexdigest()'])],
  ],
};

const RANDOMNESS: Group = {
  id: 'random', cwes: ['CWE-330', 'CWE-338', 'CWE-335'],
  variants: [
    ['token', true, module_(['import random, string', '', 'def make_token():', '    return "".join(random.choice(string.ascii_letters) for _ in range(32))'])],
    ['reset-code', true, module_(['import random', '', 'def new_reset_code():', '    return str(random.randint(100000, 999999))'])],
    ['session-id', true, module_(['import random', '', 'def start(user):', '    session_id = random.getrandbits(64)', '    return session_id'])],
    ['secrets', false, module_(['import secrets', '', 'def make_token():', '    return secrets.token_urlsafe(32)'])],
    ['system-random', false, module_(['import random', '', 'def make_token():', '    return str(random.SystemRandom().randint(0, 10 ** 12))'])],
    ['jitter', false, module_(['import random, time', '', 'def backoff(attempt):', '    time.sleep(2 ** attempt + random.random())'])],
    ['sample-data', false, module_(['import random', '', 'def fake_price():', '    return random.randint(1, 500)'])],
    ['ping-payload', false, module_(['import random, struct', '', 'class Protocol:', '    def keepalive(self):', '        self.ping_data = struct.pack("!I", random.getrandbits(32))'])],
    ['shuffle', false, module_(['import random', '', 'def pick_server(servers):', '    return random.choice(servers)'])],
  ],
};

// ── Regular expressions ─────────────────────────────────────────────────────

const regex = (stmt: string[]) => (n: Namer): Files =>
  flask(n, ['term = request.args.get("q", "")', ...stmt, 'return "ok"'], { imports: ['import re'] });

const REDOS: Group = {
  id: 'redos', cwes: ['CWE-1333', 'CWE-400', 'CWE-730', 'CWE-185'],
  variants: [
    ['nested-plus', true, regex(['re.match(r"^(\\w+\\s?)+$", term)'])],
    ['nested-star', true, regex(['re.search(r"(a*)*b", term)'])],
    ['overlapping-group', true, regex(['re.fullmatch(r"([a-z]+)*@x", term)'])],
    ['client-pattern', true, regex(['re.search(term, "some stored text")'])],
    ['linear', false, regex(['re.match(r"^[\\w ]+$", term)'])],
    ['separated-repeat', false, regex(['re.match(r"^(\\d+\\.)*\\d+$", term)'])],
    ['escaped-pattern', false, regex(['re.search(re.escape(term), "some stored text")'])],
    ['anchored-groups', false, regex(['re.match(r"^([a-z]+)-([0-9]+)$", term)'])],
  ],
};

// ── Transport ───────────────────────────────────────────────────────────────

const TLS: Group = {
  id: 'tls', cwes: ['CWE-295', 'CWE-319'],
  variants: [
    ['requests-verify-off', true, module_(['import requests', '', 'def pull():', '    return requests.get("https://api.example.com", verify=False, timeout=3)'])],
    ['session-verify-off', true, module_(['import requests', '', 'client = requests.Session()', 'client.verify = False'])],
    ['unverified-context', true, module_(['import ssl, urllib.request', '', 'def pull(url):', '    return urllib.request.urlopen("https://x", context=ssl._create_unverified_context())'])],
    ['client-context-off', true, module_(['import ssl', '', 'def context():', '    ctx = ssl.create_default_context()', '    ctx.check_hostname = False', '    ctx.verify_mode = ssl.CERT_NONE', '    return ctx'])],
    ['verified', false, module_(['import requests', '', 'def pull():', '    return requests.get("https://api.example.com", verify=True, timeout=3)'])],
    ['server-context', false, module_(['import ssl', '', 'def context(cert):', '    ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)', '    ctx.load_cert_chain(cert)', '    ctx.verify_mode = ssl.CERT_NONE', '    return ctx'])],
    ['server-default-parameter', false, module_(['import ssl', '', 'def serve(app, ssl_cert_reqs: int = ssl.CERT_NONE):', '    return app, ssl_cert_reqs'])],
    ['client-auth-context', false, module_(['import ssl', '', 'def context():', '    ctx = ssl.create_default_context(ssl.Purpose.CLIENT_AUTH)', '    ctx.verify_mode = ssl.CERT_NONE', '    return ctx'])],
  ],
};

// ── Debug mode and error detail ─────────────────────────────────────────────

const runner = (lines: string[]) => (): Files => ({ 'run.py': src('import os', 'from flask import Flask', '', 'app = Flask(__name__)', '', 'if __name__ == "__main__":', ...lines.map((l) => `    ${l}`)) });
const failing = (handler: string[]) => (n: Namer): Files =>
  flask(n, ['try:', '    int(request.args["q"])', 'except ValueError as exc:', ...handler.map((l) => `    ${l}`), 'return "ok"'], { imports: ['import logging', 'import traceback'] });

const DEBUG: Group = {
  id: 'debug', cwes: ['CWE-489', 'CWE-94', 'CWE-215'],
  variants: [
    ['run-debug', true, runner(['app.run(debug=True)'])],
    ['settings-debug', true, settings(['DEBUG = True'])],
    ['env-fallback-on', true, settings(['DEBUG = os.environ.get("DEBUG", "True")'])],
    ['run-plain', false, runner(['app.run(debug=False)'])],
    ['run-from-env', false, runner(['app.run(debug=os.environ.get("DEBUG") == "1")'])],
    ['settings-off', false, settings(['DEBUG = False'])],
    ['env-fallback-off', false, settings(['DEBUG = os.environ.get("DEBUG", "False") == "True"'])],
  ],
};

const ERRORS: Group = {
  id: 'error-detail', cwes: ['CWE-209', 'CWE-200'],
  variants: [
    ['message', true, failing(['return str(exc), 500'])],
    ['fstring', true, failing(['return {"error": f"failed: {exc}"}, 500'])],
    ['traceback', true, failing(['return traceback.format_exc(), 500'])],
    ['generic', false, failing(['return "request failed", 400'])],
    ['logged', false, failing(['logging.exception("bad input")', 'return {"error": "invalid"}, 400'])],
    ['class-name-logged', false, failing(['logging.warning("parse: %s", exc)', 'return "bad", 400'])],
  ],
};

const GROUPS = [AUTHZ, MASS, CSRF, JWT, COOKIES, LOGGING, UPLOAD, CORS, TEMPLATES, SECRETS, CRYPTO, RANDOMNESS, REDOS, TLS, DEBUG, ERRORS];

export function policyCases(seed: number): GridCase[] {
  return GROUPS.flatMap((group, g) => group.variants.map(([variant, expected, make], v) => ({
    id: `policy/${group.id}/${variant}`,
    dims: { source: 'policy', propagation: 'policy', class: group.id, sink: variant, protection: expected ? 'none' : 'safe' },
    files: make(namer(seeded(seed * 7919 + g * 101 + v))),
    expected,
    cwes: group.cwes,
  })));
}
