"""Builds every image used in README.md (3D 360-degree GIFs + 2D charts).
Run: pip install matplotlib pillow && python make_diagrams.py"""
import io
import matplotlib; matplotlib.use("Agg")
import matplotlib.pyplot as plt
from PIL import Image

plt.style.use("dark_background")
VERSIONS = ['1.45','1.46','1.47','1.48','1.49','1.50','1.51','1.52','1.53','1.54','1.55','1.56','1.58','1.59','1.61','1.62','1.63','1.64','1.65','1.66','1.67','1.68','1.69','1.70']
TESTS = [43,47,50,52,55,57,60,63,67,68,69,72,76,80,83,86,88,90,92,94,97,103,107,109]
GROUPS = [("Network and DNS",26,"#2dd4bf"),("Data and text tools",6,"#a78bfa"),("Security",3,"#f87171"),("Support workflow",12,"#60a5fa"),("Files and settings",15,"#9ca3af")]
FILES = [("main.js",810),("renderer.js",768),("checks.js",948),("checks.test.js",811),("wiring.test.js",59),("index.html",223),("zip.js",126),("preload.js",63)]
NODES = {"index.html":(-1.6,.9,0),"renderer.js":(-.7,.9,.9),"preload.js":(.2,.5,0),"main.js":(1,0,-.7),"checks.js":(1.9,.9,.4),
         "zip.js":(1.9,-.7,-.9),"Electron":(.3,-1.1,.9),"checks.test.js":(2.6,.3,1.3),"wiring.test.js":(.4,1.5,-1.2)}
EDGES = [("index.html","renderer.js"),("renderer.js","preload.js"),("preload.js","main.js"),("main.js","checks.js"),("main.js","zip.js"),
         ("main.js","Electron"),("checks.test.js","checks.js"),("checks.test.js","zip.js"),("wiring.test.js","main.js")]

def save_gif(fig, ax, name, elev=22):
    frames = []
    for angle in range(0, 360, 6):          # full 360 degree turn
        ax.view_init(elev, angle)
        buf = io.BytesIO(); fig.savefig(buf, format="png"); buf.seek(0)
        frames.append(Image.open(buf).convert("P", palette=Image.ADAPTIVE))
    frames[0].save(name, save_all=True, append_images=frames[1:], duration=80, loop=0)
    plt.close(fig)

def architecture():
    fig = plt.figure(figsize=(7, 5.5), dpi=90); ax = fig.add_subplot(projection="3d")
    for a, b in EDGES: ax.plot(*zip(NODES[a], NODES[b]), color="#888888")
    for i, (k, p) in enumerate(NODES.items()):
        ax.scatter(*p, s=240, color=plt.cm.cool(i / len(NODES))); ax.text(p[0], p[1], p[2] + .25, k, ha="center", fontsize=8)
    ax.set_title("App architecture (360 degrees)"); ax.set_axis_off(); save_gif(fig, ax, "architecture.gif")

def bars3d(name, title, vals, labels, color, zlabel):
    fig = plt.figure(figsize=(7, 5.5), dpi=90); ax = fig.add_subplot(projection="3d")
    xs = list(range(len(vals)))
    ax.bar3d(xs, [0]*len(vals), [0]*len(vals), .7, .7, vals, color=color, shade=True)
    step = max(1, len(vals)//6)
    ax.set_xticks([x+.35 for x in xs[::step]]); ax.set_xticklabels(labels[::step], fontsize=7)
    ax.set_yticks([]); ax.set_zlabel(zlabel); ax.set_title(title); save_gif(fig, ax, name, 25)

def donut3d():
    fig = plt.figure(figsize=(7, 5.5), dpi=90); ax = fig.add_subplot(projection="3d")
    import numpy as np
    tot = sum(g[1] for g in GROUPS); a0 = 0
    for n, v, c in GROUPS:
        a1 = a0 + v/tot*2*np.pi; t = np.linspace(a0, a1, 30); h = np.linspace(0, .25, 2)
        T, H = np.meshgrid(t, h)
        for r in (1.0, .55): ax.plot_surface(r*np.cos(T), r*np.sin(T), H, color=c, shade=True, linewidth=0)
        for z in (0, .25):
            R = np.linspace(.55, 1, 2); TT, RR = np.meshgrid(t, R); ax.plot_surface(RR*np.cos(TT), RR*np.sin(TT), z+0*TT, color=c, shade=True, linewidth=0)
        m = (a0+a1)/2; ax.text(1.3*np.cos(m), 1.3*np.sin(m), .3, f"{n}\n{v}", ha="center", fontsize=7); a0 = a1
    ax.set_xlim(-1.8,1.8); ax.set_ylim(-1.8,1.8); ax.set_zlim(0,1.5); ax.set_axis_off(); ax.set_title("62 buttons by group (360 degrees)"); save_gif(fig, ax, "buttons-3d.gif", 35)

def flat(name, fn, size=(7, 4)):
    fig, ax = plt.subplots(figsize=size, dpi=110); fn(ax); fig.tight_layout(); fig.savefig(name); plt.close(fig)

def line(ax):
    ax.plot(VERSIONS, TESTS, color="#2dd4bf", marker="o"); ax.set_title("Tests per version")
    ax.set_xticks(range(0, len(VERSIONS), 3)); ax.set_xticklabels(VERSIONS[::3]); ax.annotate("109", (len(VERSIONS)-1, 109), textcoords="offset points", xytext=(-8, 8))
def delta(ax):
    d = [TESTS[i]-TESTS[i-1] for i in range(1, len(TESTS))]
    ax.bar(VERSIONS[1:], d, color="#a78bfa"); ax.set_title("New tests added per version"); ax.set_xticks(range(0, len(d), 3)); ax.set_xticklabels(VERSIONS[1::3])
def files(ax):
    f = sorted(FILES, key=lambda x: x[1]); ax.barh([a for a, _ in f], [b for _, b in f], color="#60a5fa")
    for i, (_, b) in enumerate(f): ax.text(b+10, i, str(b), va="center")
    ax.set_title("Size of each source file (lines)")
def donut(ax):
    ax.pie([g[1] for g in GROUPS], labels=[f"{g[0]} ({g[1]})" for g in GROUPS], colors=[g[2] for g in GROUPS], wedgeprops=dict(width=.45), startangle=90)
    ax.text(0, 0, "62", ha="center", va="center", fontsize=22); ax.set_title("Buttons by group")

architecture()
bars3d("tests-3d.gif", "Total tests per version (360 degrees)", TESTS, VERSIONS, "#2dd4bf", "tests")
bars3d("files-3d.gif", "Lines per source file (360 degrees)", [v for _, v in FILES], [n for n, _ in FILES], "#60a5fa", "lines")
donut3d()
flat("chart-tests.png", line); flat("chart-new-tests.png", delta); flat("chart-files.png", files); flat("chart-buttons.png", donut, (6, 4.5))
print("done")
