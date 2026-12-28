# Builds the laptop for the map. Units and size are the same as on the map.
# Run: python3 tools/make-laptop.py models/laptop.glb
import sys
from shapes import *
alu=mat('aluminium','#c9ced9',.30,.92); edge=mat('edge','#eef1f7',.16,1); well=mat('well','#0c0e14',.55); key=mat('key','#181b24',.46); pad=mat('trackpad','#b9bfcc',.22,.85); glass=mat('glass','#05060a',.07,0,1); hole=mat('hole','#040508',.7); rubber=mat('rubber','#15171d',.8); scr=mat('screen','#ffffff',.5)
W,D,T=2.62,1.82,.092
base=plate(W,D,T,.135,alu,bev=.026,seg=4,n=12,name='base')
KW,KD=2.24,.86; ky=.30
cut(base,plate(KW+.05,KD+.05,.05,.045,well,(0,ky,T-.016)),well)
cut(base,plate(1.02,.60,.05,.045,hole,(0,-.505,T-.008)),hole)
plate(1.006,.586,.0065,.04,pad,(0,-.505,T-.008),bev=.002,seg=1,n=6)
cut(base,plate(.46,.06,.05,.025,alu,(0,-D/2-.012,T-.022)),alu)      # thumb groove
# sockets
def slot(x,y,w,h):
    o=plate(.05,w,h,.001,hole,(x,y,T/2-h/2),n=1); cut(base,o,hole)
for y in(.58,.42): slot(-W/2,y,.105,.034)
slot(W/2,.56,.17,.042); slot(W/2,.36,.105,.034); slot(-W/2,.24,.05,.04)
# keys: row = widths in units
rows=[[1]*14,[1]*13+[1.5],[1.5]+[1]*13,[1.8]+[1]*11+[1.7],[2.3]+[1]*10+[2.2]]
heights=[.085]+[.146]*4; gap=.0165; y=ky+KD/2
for r,(row,h) in enumerate(zip(rows,heights)):
    u=(KW-gap*(len(row)-1))/sum(row); x=-KW/2
    for k in row:
        plate(k*u,h-gap,.021,.016,key,(x+k*u/2,y-(h-gap)/2,T-.0155),bev=.005,seg=1,n=2,name='key',bottom=False); x+=k*u+gap
    y-=h+ (0.004 if r==0 else 0)
h=ky-KD/2; hh=y-h
row=[1,1,1,1.25,5.4,1.25,1,1,1,1]; u=(KW-gap*(len(row)-1))/sum(row); x=-KW/2
for i,k in enumerate(row):
    if i==8:   # up and down share one place
        for q in(0,1): plate(k*u,(hh-gap)/2,.021,.012,key,(x+k*u/2,h+hh/4+q*hh/2,T-.0155),bev=.004,seg=1,n=2,name='key',bottom=False)
    else: plate(k*u,hh*(.5 if i in(7,9) else 1)-(0 if i not in(7,9) else gap/2),.021,.016 if i not in(7,9) else .012,key,(x+k*u/2,h+(hh/2 if i not in(7,9) else hh/4),T-.0155),bev=.005 if i not in(7,9) else .004,seg=1,n=2,name='key',bottom=False)
    x+=k*u+gap
# speaker holes
for s in(-1,1):
    for a in range(3):
        for b in range(22):
            bm=bmesh.new(); bmesh.ops.create_circle(bm,cap_ends=True,segments=6,radius=.0075); me=bpy.data.meshes.new('h'); bm.to_mesh(me); bm.free(); me.materials.append(hole)
            o=bpy.data.objects.new('dot',me); C.objects.link(o); o.location=(s*(1.185+a*.026),ky-KD/2+.02+b*.039+(a%2)*.0195,T+.0006)
for x in(-1.1,1.1):
    for yy in(-.72,.72): plate(.2,.07,.02,.034,rubber,(x,yy,-.016),n=4)
# lid, built flat and then opened
hy=D/2-.05
lid=bpy.data.objects.new('lid',None); C.objects.link(lid); lid.location=(0,hy,T+.006)
parts=[plate(W,1.72,.048,.135,alu,(0,.86+.03,0),bev=.018,seg=3,n=12,name='lidshell'),
 plate(W-.035,1.72-.035,.006,.12,glass,(0,.89,.0455),bev=.002,seg=1,n=12,name='bezel'),
 plate(.024,.024,.002,.0119,hole,(0,.89+.835,.0515),n=4)]
me=bpy.data.meshes.new('screen'); sw,sh=2.48,1.55; cy=.90; bm=bmesh.new(); o2=outline(sw,sh,.03,5); f=bm.faces.new([bm.verts.new((x,y2+cy,.0523)) for x,y2 in o2]); uv=bm.loops.layers.uv.new('UV')
for l in f.loops: l[uv].uv=(l.vert.co.x/sw+.5,(l.vert.co.y-cy)/sh+.5)
bm.to_mesh(me); bm.free(); me.materials.append(scr); so=bpy.data.objects.new('screen',me); C.objects.link(so); parts.append(so)
for p in parts: p.parent=lid
# hinge line
bm=bmesh.new(); bmesh.ops.create_cone(bm,cap_ends=True,segments=20,radius1=.03,radius2=.03,depth=1.9); me=bpy.data.meshes.new('hinge'); bm.to_mesh(me); bm.free(); me.materials.append(rubber)
for p in me.polygons:p.use_smooth=len(p.vertices)==4
ho=bpy.data.objects.new('hinge',me); C.objects.link(ho); ho.rotation_euler[1]=math.pi/2; ho.location=(0,hy,T+.004)
lid.rotation_euler[0]=math.radians(180-69-90+0)*0+math.radians(71)   # screen leans back a little
bpy.context.view_layer.update()
mw=so.matrix_world.copy(); so.parent=None; so.data.transform(mw); so.matrix_world.identity()
join('laptop',before=('screen',))
bpy.data.objects.remove(lid)
export(sys.argv[1])
