"""Mugglow: an invented coffee shop with a login page, used to record the demo.

It is unsafe on purpose: it uses HTTP, so the password can be read on the network.
Run it only inside the isolated virtual network:

    sudo python3 coffee.py 10.0.0.2 80
"""
import sys
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from urllib.parse import parse_qs

# Invented login, public on purpose.
USERNAME = "demo.user"
PASSWORD = "not-a-real-password"
MAX_BODY = 4096

STYLE = """
* { box-sizing: border-box; margin: 0; }
body { min-height: 100vh; font-family: system-ui, sans-serif; color: #3b2a20;
  background: linear-gradient(135deg, #fff7ed, #fde7d3 55%, #f6d5dc); }
header, main, footer { max-width: 980px; margin: auto; padding: 24px; }
header { display: flex; justify-content: space-between; align-items: center; }
.logo { font-size: 22px; font-weight: 800; color: inherit; text-decoration: none; }
nav a { margin-left: 22px; color: #7a5a45; text-decoration: none; }
.hero { display: grid; grid-template-columns: 1.2fr 1fr; gap: 48px; align-items: center; padding: 48px 0; }
.pill { display: inline-block; padding: 6px 14px; border-radius: 99px; background: #fff; font-size: 14px; }
h1 { margin: 18px 0; font-size: 52px; line-height: 1.08; letter-spacing: -1px; }
h1 span { color: transparent; background: linear-gradient(90deg, #b45309, #db2777);
  -webkit-background-clip: text; background-clip: text; }
p { line-height: 1.6; color: #7a5a45; }
.card { padding: 28px; border-radius: 22px; background: #ffffffd9; box-shadow: 0 18px 50px #b4530922; }
.card h2 { margin-bottom: 6px; }
label { display: block; margin: 16px 0 6px; font-size: 14px; font-weight: 600; }
input { width: 100%; padding: 13px; border: 1px solid #ead7c7; border-radius: 12px; font: inherit; }
button { width: 100%; margin-top: 22px; padding: 14px; border: 0; border-radius: 12px; color: #fff;
  font: inherit; font-weight: 700; cursor: pointer; background: linear-gradient(90deg, #b45309, #db2777); }
.error { margin-top: 12px; color: #b91c1c; }
.grid { display: grid; grid-template-columns: repeat(3, 1fr); gap: 20px; }
.grid h3 { margin: 10px 0 6px; }
.icon { font-size: 28px; }
footer { font-size: 14px; color: #7a5a45; }
@media (max-width: 760px) { .hero, .grid { grid-template-columns: 1fr; } h1 { font-size: 40px; } }
"""


def page(content):
    return f"""<!DOCTYPE html>
<html lang="en">
<head>
<meta charset="utf-8">
<meta name="viewport" content="width=device-width, initial-scale=1">
<title>Mugglow Coffee</title>
<link rel="icon" href="data:,">
<style>{STYLE}</style>
</head>
<body>
<header>
  <a class="logo" href="/">☕ Mugglow</a>
  <nav><a href="/#why">Why us</a><a href="/#login">Sign in</a></nav>
</header>
<main>{content}</main>
<footer>© 2026 Mugglow Coffee. Made with love and caffeine.</footer>
</body>
</html>"""


def card(icon, title, text):
    return f'<div class="card"><div class="icon">{icon}</div><h3>{title}</h3><p>{text}</p></div>'


def login_page(error=""):
    message = f'<p class="error">{error}</p>' if error else ""
    return page(f"""
<section class="hero">
  <div>
    <span class="pill">✨ Freshly roasted every morning</span>
    <h1>Your daily coffee, <span>made brighter</span></h1>
    <p>Order ahead, skip the line and collect a free cup after every ten. Good mornings start here.</p>
  </div>
  <form class="card" id="login" method="post" action="/login">
    <h2>Welcome back</h2>
    <p>Sign in to see your rewards.</p>
    {message}
    <label for="username">Username</label>
    <input id="username" name="username" autocomplete="off" required>
    <label for="password">Password</label>
    <input id="password" name="password" type="password" autocomplete="off" required>
    <button>Sign in</button>
  </form>
</section>
<section class="grid" id="why">
  {card("🌱", "Honest beans", "Small farms, fair prices, great taste.")}
  {card("⚡", "Ready in minutes", "Order on your phone and just pick it up.")}
  {card("🎁", "Sweet rewards", "Every tenth coffee is on us.")}
</section>""")


def rewards_page():
    return page(f"""
<section style="padding: 48px 0">
  <span class="pill">✨ Signed in</span>
  <h1>Good morning, <span>coffee lover</span></h1>
  <p>You have 7 of 10 cups. Three more and the next one is free.</p>
</section>
<section class="grid">
  {card("☕", "Flat white", "Your usual. Ready in 4 minutes.")}
  {card("🥐", "Butter croissant", "Still warm. Goes well with your usual.")}
  {card("🎁", "Free cup", "Unlocks after 3 more coffees.")}
</section>""")


class CoffeeShop(BaseHTTPRequestHandler):
    timeout = 10

    def send_page(self, html, status=200):
        body = html.encode()
        self.send_response(status)
        self.send_header("Content-Type", "text/html; charset=utf-8")
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def do_GET(self):
        if self.path == "/":
            self.send_page(login_page())
        else:
            self.send_page(page("<h1>Page not found</h1>"), 404)

    def do_POST(self):
        length = self.headers.get("Content-Length", "")
        if self.path != "/login" or not length.isdecimal() or int(length) > MAX_BODY:
            self.close_connection = True
            self.send_page(page("<h1>Bad request</h1>"), 400)
            return
        form = parse_qs(self.rfile.read(int(length)).decode("utf-8", "replace"))
        if form.get("username") == [USERNAME] and form.get("password") == [PASSWORD]:
            self.send_page(rewards_page())
        else:
            self.send_page(login_page("Wrong username or password."), 401)


if __name__ == "__main__":
    address = sys.argv[1] if len(sys.argv) > 1 else "127.0.0.1"
    port = int(sys.argv[2]) if len(sys.argv) > 2 else 8080
    print(f"Mugglow is open at http://{address}:{port}  (Ctrl+C to close)")
    try:
        ThreadingHTTPServer((address, port), CoffeeShop).serve_forever()
    except KeyboardInterrupt:
        print("\nClosed.")
