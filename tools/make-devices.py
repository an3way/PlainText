# Builds the server, the router, the plain box and the padlocks for the map.
# Run: python3 tools/make-devices.py models/devices.glb
# The materials "tint" and "light" get their colour on the page, because it depends on the findings.
import sys
from shapes import *

tint=mat('tint','#6d7a96',.3,.85); light=mat('light','#ffffff',.5); well=mat('well','#0a0c12',.6)
bay=mat('bay','#2a303f',.38,.7); steel=mat('steel','#e3e8f2',.16,1); black=mat('black','#14171f',.42,.3)

def front(w,h,depth,r,m,x,y,z,**more):
    """A plate that faces the viewer. y is the plane it starts from."""
    o=plate(w,h,depth,r,m,(x,y,z),**more); o.rotation_euler[0]=math.pi/2; return o
def tube(points,radius,m,segments=14):
    c=bpy.data.curves.new('tube','CURVE'); c.dimensions='3D'; c.bevel_depth=radius; c.bevel_resolution=3; c.use_fill_caps=True
    s=c.splines.new('POLY'); s.points.add(len(points)-1)
    for p,q in zip(s.points,points): p.co=(*q,1)
    o=bpy.data.objects.new('tube',c); C.objects.link(o); dg=bpy.context.evaluated_depsgraph_get(); me=bpy.data.meshes.new_from_object(o.evaluated_get(dg)); bpy.data.objects.remove(o)
    me.materials.clear(); me.materials.append(m)
    for p in me.polygons: p.use_smooth=True
    me.set_sharp_from_angle(angle=.9)
    o=bpy.data.objects.new('tube',me); C.objects.link(o); return o
def crisp(o):
    """Keeps flat faces flat. After cutting, soft shading would bend the light on them."""
    o.data.set_sharp_from_angle(angle=.2)
done=[]
def finish(name): join(name,done); done.append(name)

# server: three units in a rack
W,D,H=1.25,.98,.385
for i in range(3):
    z=.035+i*.425; f=-D/2
    body=plate(W,D,H,.07,tint,(0,0,z),bev=.028,seg=3,n=10)
    cut(body,front(W-.13,H-.105,.1,.03,well,0,f+.045,z+H/2,n=4),well)
    for j in range(4):
        x=-.462+j*.19
        front(.172,H-.135,.034,.014,bay,x,f+.047,z+H/2,bev=.007,seg=1,n=3,bottom=False)
        front(.085,.022,.004,.01,well,x,f+.0135,z+H/2+.06,n=3)
        front(.034,.034,.006,.0165,light,x,f+.0135,z+H/2-.062,n=4)
    for j in range(5): front(.022,H-.16,.02,.01,bay,.315+j*.05,f+.047,z+H/2,n=2)
    if i<2: plate(W-.12,D-.12,.05,.04,well,(0,0,z+H-.004),n=3)
    else:
        for j in range(9): cut(body,plate(.05,.34,.05,.024,well,(-.4+j*.1,.16,z+H-.012),n=3),well)
for o in [o for o in C.objects if o.data.materials[0]==tint]: crisp(o)
for x in(-.5,.5):
    for y in(-.36,.36): plate(.13,.13,.04,.06,well,(x,y,0),n=4)
finish('server')

# router
W,D,H=1.62,1.0,.215; z=.04; f=-D/2
body=plate(W,D,H,.2,tint,(0,0,z),bev=.05,seg=4,n=12)
for j in range(11): cut(body,plate(.042,.40,.05,.02,well,(-.5+j*.1,.12,z+H-.012),n=3),well)
cut(body,front(.74,.062,.08,.03,well,0,f+.03,z+H/2,n=4),well)
crisp(body)
for j in range(4): front(.07,.032,.012,.015,light,-.255+j*.17,f+.031,z+H/2,n=4)
for s in(-1,1):
    x=s*.6; o=tube([(x-.075,D/2+.02,z+H*.62),(x+.075,D/2+.02,z+H*.62)],.062,black)
    a=plate(.115,.05,1.12,.024,black,(x,D/2+.02,z+H*.62),bev=.012,seg=2,n=4); a.rotation_euler[1]=s*.2
for x in(-.55,.55):
    for y in(-.3,.3): plate(.14,.14,.045,.065,well,(x,y,0),n=4)
finish('router')

# plain box: something without a name
W,D,H=1.08,.92,.56; z=.04; f=-D/2
body=plate(W,D,H,.1,tint,(0,0,z),bev=.03,seg=3,n=10)
ring=plate(W+.02,D+.02,.018,.11,well,(0,0,z+H*.68),n=7); cut(ring,plate(W-.03,D-.03,.1,.09,well,(0,0,z+H*.68-.03),n=7),well)
hollow=plate(W+.1,D+.1,.0175,.12,well,(0,0,z+H*.68),n=7); cut(hollow,plate(W-.028,D-.028,.1,.09,well,(0,0,z+H*.68-.03),n=7),well); cut(body,hollow,well); bpy.data.objects.remove(ring); crisp(body)
front(.075,.075,.008,.037,light,.36,f,z+H*.34,n=6)
for x in(-.4,.4):
    for y in(-.32,.32): plate(.14,.14,.045,.065,well,(x,y,0),n=4)
finish('box')

# padlocks, the middle of the body is at -0.02
def padlock(name,is_open):
    body=front(.47,.38,.2,.085,tint,0,.1,-.02,bev=.032,seg=3,n=10)
    cut(body,front(.085,.085,.05,.0424,well,0,-.075,.005,n=6),well)
    cut(body,front(.034,.115,.05,.012,well,0,-.075,-.045,n=3),well)
    crisp(body)
    r=.137; up=.10 if is_open else 0
    arc=[(-r*math.cos(math.pi*i/18),0,.27+up+r*math.sin(math.pi*i/18)) for i in range(19)]
    path=[(-r,0,.1)]+arc+[(r,0,.12 if not is_open else .27+up-.045)]
    if is_open: path=[(-r+(x+r)*math.cos(.55),(x+r)*-math.sin(.55),z) for x,_,z in path]   # turned around the long leg
    tube(path,.04,steel)
    finish(name)
padlock('lock-closed',False); padlock('lock-open',True)
export(sys.argv[1])
