# Shared helpers for the Blender models. Needs the bpy package (pip install bpy).
import bpy, bmesh, math
bpy.ops.wm.read_factory_settings(use_empty=True)
C=bpy.context.scene.collection
def lin(h):
    c=[int(h[i:i+2],16)/255 for i in(1,3,5)]
    return [x/12.92 if x<=.04045 else ((x+.055)/1.055)**2.4 for x in c]+[1]
def mat(n,col,rough,metal=0,coat=0):
    m=bpy.data.materials.new(n); m.use_nodes=True; b=next(x for x in m.node_tree.nodes if x.type=='BSDF_PRINCIPLED')
    b.inputs['Base Color'].default_value=lin(col); b.inputs['Roughness'].default_value=rough; b.inputs['Metallic'].default_value=metal; b.inputs['Coat Weight'].default_value=coat; b.inputs['Coat Roughness'].default_value=.05
    return m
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

def join(name, before=()):
    """Joins every new part into one object, so the browser draws few objects."""
    bpy.context.view_layer.update()
    parts=[o for o in C.objects if o.type=='MESH' and o.name not in before]
    for o in parts:
        mw=o.matrix_world.copy(); o.parent=None; o.data=o.data.copy(); o.data.transform(mw); o.matrix_world.identity()
    with bpy.context.temp_override(active_object=parts[0],object=parts[0],selected_objects=parts,selected_editable_objects=parts): bpy.ops.object.join()
    o=parts[0]; o.name=name; wn=o.modifiers.new('wn','WEIGHTED_NORMAL'); wn.keep_sharp=True; wn.weight=100; wn.mode='FACE_AREA'
    o.modifiers.new('t','TRIANGULATE')
    print(name,'triangles',sum(len(p.vertices)-2 for p in o.data.polygons),'materials',len(o.data.materials))
    return o
def export(path):
    bpy.ops.export_scene.gltf(filepath=path,export_format='GLB',export_apply=True,export_yup=True,export_texcoords=True,export_animations=False)
