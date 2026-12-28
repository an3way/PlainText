# Builds the laptop for the map. Units and size are the same as on the map. Run: python3 laptop.py laptop.glb
import bpy, bmesh, math, sys
bpy.ops.wm.read_factory_settings(use_empty=True)
C=bpy.context.scene.collection
def lin(h):
    c=[int(h[i:i+2],16)/255 for i in(1,3,5)]
    return [x/12.92 if x<=.04045 else ((x+.055)/1.055)**2.4 for x in c]+[1]
def mat(n,col,rough,metal=0,coat=0):
    m=bpy.data.materials.new(n); m.use_nodes=True; b=next(x for x in m.node_tree.nodes if x.type=='BSDF_PRINCIPLED')
    b.inputs['Base Color'].default_value=lin(col); b.inputs['Roughness'].default_value=rough; b.inputs['Metallic'].default_value=metal; b.inputs['Coat Weight'].default_value=coat; b.inputs['Coat Roughness'].default_value=.05
    return m
alu=mat('aluminium','#c9ced9',.30,.92); edge=mat('edge','#eef1f7',.16,1); well=mat('well','#0c0e14',.55); key=mat('key','#181b24',.46); pad=mat('trackpad','#b9bfcc',.22,.85); glass=mat('glass','#05060a',.07,0,1); hole=mat('hole','#040508',.7); rubber=mat('rubber','#15171d',.8); scr=mat('screen','#ffffff',.5)
def outline(w,d,r,n):
    p=[]
    for cx,cy,a0 in((w/2-r,d/2-r,0),(-w/2+r,d/2-r,90),(-w/2+r,-d/2+r,180),(w/2-r,-d/2+r,270)):
        for i in range(n+1):
            a=math.radians(a0+90*i/n); p.append((cx+r*math.cos(a),cy+r*math.sin(a)))
    return p
def plate(w,d,h,r,m,at=(0,0,0),bev=0,seg=2,n=8,name='p',bottom=True):
    """Rounded plate, z from 0 to h, with a soft edge."""
    bm=bmesh.new(); vs=[bm.verts.new((x,y,0)) for x,y in outline(w,d,r,n)]; f=bm.faces.new(vs)
    ex=bmesh.ops.extrude_face_region(bm,geom=[f]); up=[v for v in ex['geom'] if isinstance(v,bmesh.types.BMVert)]; bmesh.ops.translate(bm,vec=(0,0,h),verts=up)
    bmesh.ops.recalc_face_normals(bm,faces=bm.faces)
    if bev:
        rim=[e for e in bm.edges if abs(e.verts[0].co.z-e.verts[1].co.z)<1e-6 and (bottom or e.verts[0].co.z>h/2)]
        bmesh.ops.bevel(bm,geom=rim,offset=bev,segments=seg,profile=.6,affect='EDGES',clamp_overlap=True)
    me=bpy.data.meshes.new(name); bm.to_mesh(me); bm.free()
    for p in me.polygons: p.use_smooth=True
    me.set_sharp_from_angle(angle=.62); me.materials.append(m)
    o=bpy.data.objects.new(name,me); C.objects.link(o); o.location=at; return o
def cut(o,cutter,m):
    cutter.data.materials.clear(); cutter.data.materials.append(m); o.data.materials.append(m)
    b=o.modifiers.new('b','BOOLEAN'); b.object=cutter; b.operation='DIFFERENCE'; b.solver='EXACT'; b.material_mode='TRANSFER'
    dg=bpy.context.evaluated_depsgraph_get(); me=bpy.data.meshes.new_from_object(o.evaluated_get(dg)); o.modifiers.clear(); o.data=me; bpy.data.objects.remove(cutter)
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
# join by material so the browser draws few objects
groups={}
for o in [o for o in C.objects if o.type=='MESH']:
    mw=o.matrix_world.copy(); o.parent=None; o.data=o.data.copy(); o.data.transform(mw); o.matrix_world.identity()
ms=[o for o in C.objects if o.type=='MESH']
big=[o for o in ms if o.name!='screen']
with bpy.context.temp_override(active_object=big[0],object=big[0],selected_objects=big,selected_editable_objects=big): bpy.ops.object.join()
bpy.data.objects.remove(lid)
o=big[0]; o.name='laptop'; wn=o.modifiers.new('wn','WEIGHTED_NORMAL'); wn.keep_sharp=True; wn.weight=100; wn.mode='FACE_AREA'; t=o.modifiers.new('t','TRIANGULATE'); t.keep_custom_normals=True if hasattr(t,'keep_custom_normals') else None
print('triangles',sum(len(p.vertices)-2 for p in o.data.polygons),'materials',len(o.data.materials))
bpy.ops.export_scene.gltf(filepath=sys.argv[1],export_format='GLB',export_apply=True,export_yup=True,export_texcoords=True,export_animations=False)
