// The 3D map: devices, connections and flying packets.
import * as THREE from '../vendor/three/three.module.js';
import { OrbitControls } from '../vendor/three/OrbitControls.js';
import { flyingCards, portWalls } from './attacks.js';
import { distanceToFit, middleOf } from './camera.js';
import { state, reducedMotion, onSelectionChange, onDataChange, select, selectNode, nodeOf, drawTime } from './ui.js';

const RED = 0xff4a5c;
const BLUE = 0x5c9bff;
const FLIGHT_TIME = 1.1; // seconds a packet needs to cross its line
const MIN_GAP = 0.1;     // seconds between two packets on the same line and in the same direction
const MAX_PACKETS = 300; // packets visible at the same time

const CARD_PIXELS = 25;  // cards are never lower than this, so they can be read on a phone
const MAX_TEXTURES = 32; // texts kept ready for cards

const FEW_PLACES = 4;    // up to this many, the camera comes closer

const linear = color => new THREE.Color(color).convertSRGBToLinear();

function place(object, x, y, z) {
  object.position.set(x, y, z);
  return object;
}

/* ---------- materials ---------- */
// Every material remembers its node, so the other nodes can fade when one is selected.
const materials = [];

function register(material, nodeKey) {
  material.userData = { node: nodeKey, opacity: material.opacity, target: material.opacity };
  materials.push(material);
  return material;
}

// Reacts to light: metal, glass, plastic.
const solid = (nodeKey, { color, ...options }) =>
  register(new THREE.MeshPhysicalMaterial({ transparent: true, color: linear(color), ...options }), nodeKey);

// Always the same brightness: lights, lines, the laptop screen.
function glowing(nodeKey, { color, ...options }) {
  const material = new THREE.MeshBasicMaterial({ transparent: true, toneMapped: false, ...options });
  if (color !== undefined) material.color = linear(color);
  return register(material, nodeKey);
}

/* ---------- shapes ---------- */
// A box with rounded corners and soft edges.
function slab(width, depth, height, radius, material) {
  const bevel = Math.min(0.035, height / 3);
  const x = width / 2 - bevel;
  const y = depth / 2 - bevel;
  const r = radius;
  const shape = new THREE.Shape();
  shape.moveTo(-x + r, -y);
  shape.lineTo(x - r, -y);
  shape.quadraticCurveTo(x, -y, x, -y + r);
  shape.lineTo(x, y - r);
  shape.quadraticCurveTo(x, y, x - r, y);
  shape.lineTo(-x + r, y);
  shape.quadraticCurveTo(-x, y, -x, y - r);
  shape.lineTo(-x, -y + r);
  shape.quadraticCurveTo(-x, -y, -x + r, -y);
  const geometry = new THREE.ExtrudeGeometry(shape, {
    depth: height - 2 * bevel, bevelSize: bevel, bevelThickness: bevel, bevelSegments: 4, curveSegments: 10,
  });
  geometry.rotateX(-Math.PI / 2);
  geometry.translate(0, bevel, 0);
  return new THREE.Mesh(geometry, material);
}

const ball = (radius, material) => new THREE.Mesh(new THREE.SphereGeometry(radius, 12, 12), material);

function padlock(key, closed, color) {
  const group = new THREE.Group();
  const body = solid(key, { color, metalness: 0.35, roughness: 0.18, clearcoat: 1 });
  group.add(place(slab(0.46, 0.2, 0.36, 0.07, body), 0, -0.2, 0));
  const shackle = new THREE.Mesh(
    new THREE.TorusGeometry(0.15, 0.038, 12, 28, Math.PI),
    solid(key, { color: 0xe8edf8, metalness: 1, roughness: 0.12 }));
  if (closed) place(shackle, 0, 0.17, 0);
  else {
    place(shackle, 0.15, 0.24, 0);
    shackle.rotation.z = -0.5;
  }
  group.add(shackle);
  return group;
}

// The picture on the laptop screen: a gradient with a pulse line.
function screenTexture() {
  const canvas = document.createElement('canvas');
  canvas.width = 1024;
  canvas.height = 660;
  const ctx = canvas.getContext('2d');
  const gradient = ctx.createLinearGradient(0, 0, 1024, 660);
  gradient.addColorStop(0, '#1b3f9c');
  gradient.addColorStop(0.55, '#4a1f6b');
  gradient.addColorStop(1, '#a32345');
  ctx.fillStyle = gradient;
  ctx.fillRect(0, 0, 1024, 660);
  ctx.lineWidth = 7;
  ctx.strokeStyle = '#ffffff';
  ctx.beginPath();
  for (let x = 0; x <= 1024; x += 8) {
    const y = 330 + Math.sin(x / 38) * 70 * Math.exp(-(((x - 512) / 230) ** 2));
    if (x) ctx.lineTo(x, y);
    else ctx.moveTo(x, y);
  }
  ctx.stroke();
  const texture = new THREE.CanvasTexture(canvas);
  texture.encoding = THREE.sRGBEncoding;
  texture.anisotropy = 8;
  return texture;
}

/* ---------- devices ---------- */
function addLaptop(group, key) {
  const aluminium = solid(key, { color: 0xd5dbe8, metalness: 0.9, roughness: 0.22, clearcoat: 0.6 });
  group.add(place(slab(2.5, 1.7, 0.13, 0.14, aluminium), 0, 0.1, 0.25));

  const keys = solid(key, { color: 0x11141c, roughness: 0.5 });
  for (let row = 0; row < 4; row++) {
    for (let col = 0; col < 11; col++) {
      group.add(place(slab(0.165, 0.15, 0.03, 0.03, keys), -0.95 + col * 0.19, 0.225, -0.32 + row * 0.18));
    }
  }
  const touchpad = solid(key, { color: 0x9aa4b8, metalness: 0.8, roughness: 0.3 });
  group.add(place(slab(0.8, 0.46, 0.012, 0.05, touchpad), 0, 0.226, 0.72));

  const lid = slab(2.5, 1.62, 0.08, 0.12, aluminium);
  lid.position.z = -0.81;
  const screen = new THREE.Mesh(new THREE.PlaneGeometry(2.36, 1.48), glowing(key, { map: screenTexture() }));
  screen.rotation.x = -Math.PI / 2;
  place(screen, 0, 0.084, -0.81);
  const hinge = new THREE.Group();
  hinge.add(lid, screen);
  place(hinge, 0, 0.2, -0.6);
  hinge.rotation.x = 1.22;
  group.add(hinge);
}

function addServer(group, key, metal, light) {
  const slot = () => solid(key, { color: 0x0c0f18, roughness: 0.4 });
  for (let i = 0; i < 3; i++) {
    const y = i * 0.45;
    group.add(place(slab(1.25, 0.95, 0.38, 0.09, metal), 0, 0.12 + y, 0));
    for (let j = 0; j < 3; j++) group.add(place(ball(0.032, light), -0.45 + j * 0.13, 0.31 + y, 0.476));
    group.add(place(slab(0.42, 0.02, 0.05, 0.008, slot()), 0.3, 0.285 + y, 0.472));
  }
}

function addRouter(group, metal, light) {
  group.add(place(slab(1.6, 0.95, 0.26, 0.14, metal), 0, 0.12, 0.1));
  for (const x of [-0.55, 0.55]) {
    const antenna = new THREE.Mesh(new THREE.CylinderGeometry(0.045, 0.055, 1.25, 20), metal);
    antenna.rotation.z = -x * 0.25;
    group.add(place(antenna, x * 1.1, 0.9, -0.25));
  }
  for (let j = 0; j < 4; j++) group.add(place(ball(0.034, light), -0.27 + j * 0.18, 0.25, 0.577));
}

function addCrystal(group, key, node) {
  const crystal = new THREE.Mesh(
    new THREE.IcosahedronGeometry(0.62, 0),
    solid(key, { color: node.bad ? 0xc22742 : 0x3f66c2, metalness: 0.55, roughness: 0.1, clearcoat: 1, flatShading: true }));
  group.add(place(crystal, 0, 0.95, 0));
  return crystal;
}

// One box for a program, three small ones for a group.
function addBoxes(group, count, metal, light) {
  const size = count === 1 ? 1 : 0.6;
  for (let i = 0; i < count; i++) {
    const angle = i / count * 2 * Math.PI;
    const distance = count === 1 ? 0 : 0.55;
    const x = Math.cos(angle) * distance;
    const z = Math.sin(angle) * distance;
    group.add(place(slab(size, size, size * 0.8, 0.1, metal), x, 0.12, z));
    group.add(place(ball(0.04, light), x, 0.12 + size * 0.4, z + size / 2));
  }
}

const baseRadius = key => key === 'you' ? 2.1 : 1.25;

// A round glass base with a glowing edge.
function addBase(group, key, node, light) {
  const radius = baseRadius(key);
  const glass = solid(key, {
    color: node.bad ? 0xff7d8b : 0x8db8ff, metalness: 0, roughness: 0.04, clearcoat: 1,
    opacity: 0.16, envMapIntensity: 1.3, depthWrite: false,
  });
  const disc = new THREE.Mesh(new THREE.CylinderGeometry(radius, radius, 0.09, 72), glass);
  disc.position.y = 0.04;
  const ring = new THREE.Mesh(new THREE.TorusGeometry(radius, 0.014, 8, 96), light);
  ring.rotation.x = Math.PI / 2;
  ring.position.y = 0.09;
  group.add(disc, ring);
}

/* ---------- attacks ---------- */
// A readable text on a small dark card that always faces the camera.
function cardTexture(text, color) {
  const canvas = document.createElement('canvas');
  const ctx = canvas.getContext('2d');
  const font = '500 44px "Geist Mono", monospace';
  ctx.font = font;
  canvas.width = Math.ceil(ctx.measureText(text).width) + 72;
  canvas.height = 96;
  ctx.font = font; // a new size resets the canvas
  const [w, h, r] = [canvas.width, canvas.height, 26];
  ctx.beginPath();
  ctx.moveTo(4 + r, 4);
  ctx.arcTo(w - 4, 4, w - 4, h - 4, r);
  ctx.arcTo(w - 4, h - 4, 4, h - 4, r);
  ctx.arcTo(4, h - 4, 4, 4, r);
  ctx.arcTo(4, 4, w - 4, 4, r);
  ctx.closePath();
  ctx.fillStyle = 'rgba(12,14,21,.94)';
  ctx.fill();
  ctx.lineWidth = 5;
  ctx.strokeStyle = color;
  ctx.stroke();
  ctx.fillStyle = '#ffffff';
  ctx.textBaseline = 'middle';
  ctx.fillText(text, 36, h / 2 + 3);
  const texture = new THREE.CanvasTexture(canvas);
  texture.encoding = THREE.sRGBEncoding;
  texture.anisotropy = 8;
  return { texture, shape: w / h };
}

function newCard() {
  const card = new THREE.Sprite(new THREE.SpriteMaterial({ transparent: true, toneMapped: false, depthTest: false }));
  card.renderOrder = 5; // in front of padlocks and lines
  return card;
}

const DOOR = { waiting: linear(0x39415a), knocked: linear(0xffd2c4), closed: linear(0xc23a52), open: linear(0xffffff) };
const DOOR_SIZE = [0.045, 0.3];

// Doors in rings around the device, one for each port that was tried.
function addDoors(group, key, { doors }) {
  const rows = doors.length > 40 ? 2 : 1;
  const perRow = Math.ceil(doors.length / rows);
  const radius = baseRadius(key) + 0.34;
  const width = Math.min(0.24, 2 * Math.PI * radius / perRow * 0.74);
  const mesh = new THREE.InstancedMesh(
    slab(width, ...DOOR_SIZE, 0.015, null).geometry, solid(key, { color: 0xffffff, metalness: 0.1, roughness: 0.42 }), doors.length);
  const spot = new THREE.Object3D();
  const spots = doors.map((door, i) => {
    const angle = (i % perRow) / perRow * 2 * Math.PI;
    return { angle, x: Math.sin(angle) * radius, y: 0.04 + Math.floor(i / perRow) * 0.37, z: Math.cos(angle) * radius };
  });
  function draw(i, color, isOpen) {
    const { angle, x, y, z } = spots[i];
    spot.position.set(x, y, z);
    spot.rotation.set(0, angle + (isOpen ? 1.15 : 0), 0); // an open door stands ajar
    spot.scale.setScalar(isOpen ? 1.25 : 1);
    spot.updateMatrix();
    mesh.setMatrixAt(i, spot.matrix);
    mesh.setColorAt(i, color);
  }
  doors.forEach((door, i) => draw(i, DOOR.waiting, false));
  mesh.frustumCulled = false; // its size is only known for one door
  group.add(mesh);
  return { mesh, draw, spots };
}

/* ---------- surroundings ---------- */
// Bright panels around the scene. They are never visible, only reflected in the metal and glass.
function reflections(renderer) {
  const studio = new THREE.Scene();
  studio.background = new THREE.Color(0x0b0e18);
  const panels = [ // x, y, z, width, height, color, brightness
    [0, 9, 0, 12, 5, 0xffffff, 5],
    [-9, 3, 3, 4, 9, 0x6f9cff, 3.5],
    [9, 3, -3, 4, 9, 0xff6f8a, 3],
    [0, 3, 10, 9, 2, 0xffffff, 2.5],
  ];
  for (const [x, y, z, width, height, color, brightness] of panels) {
    const panel = new THREE.Mesh(
      new THREE.PlaneGeometry(width, height),
      new THREE.MeshBasicMaterial({ color: new THREE.Color(color).multiplyScalar(brightness), side: THREE.DoubleSide }));
    place(panel, x, y, z).lookAt(0, 0, 0);
    studio.add(panel);
  }
  return new THREE.PMREMGenerator(renderer).fromScene(studio, 0.02).texture;
}

function dottedFloor() {
  const points = [];
  for (let x = -16; x <= 16; x++) {
    for (let z = -16; z <= 16; z++) {
      if (x * x + z * z < 256) points.push(x * 0.75, -0.02, z * 0.75);
    }
  }
  const geometry = new THREE.BufferGeometry();
  geometry.setAttribute('position', new THREE.Float32BufferAttribute(points, 3));
  return new THREE.Points(geometry, new THREE.PointsMaterial({ color: 0x4a5678, size: 1.6, sizeAttenuation: false }));
}

/* ---------- start ---------- */
export function startScene() {
  const stage = document.getElementById('stage');
  let labels = [];

  const renderer = new THREE.WebGLRenderer({ antialias: true, alpha: true });
  renderer.setPixelRatio(Math.min(devicePixelRatio, 2));
  renderer.outputEncoding = THREE.sRGBEncoding;
  renderer.toneMapping = THREE.ACESFilmicToneMapping;
  renderer.toneMappingExposure = 1.15;
  const canvas = renderer.domElement;
  stage.append(canvas);

  const scene = new THREE.Scene();
  scene.environment = reflections(renderer);
  scene.add(place(new THREE.DirectionalLight(0xffffff, 1.3), 4, 10, 6));
  scene.add(dottedFloor());

  const camera = new THREE.PerspectiveCamera(36, 1, 0.1, 100);
  camera.position.set(3, 11, 17);
  const controls = new OrbitControls(camera, canvas);
  controls.enableDamping = true;
  controls.enablePan = false;
  controls.minDistance = 7;
  controls.maxDistance = 60;
  controls.maxPolarAngle = 1.4;
  controls.autoRotate = !reducedMotion;
  controls.autoRotateSpeed = 0.35;

  /* devices and the lines between them */
  let world = null; // everything that depends on the open file
  let groups;
  let curves;
  let detours; // from the device in the middle to the real target
  let locks;
  let crystals;
  let flying; // the packets that are drawn, sorted by time
  let walls; // port scans
  let cards; // readable data on its way
  let extent; // distance of the outermost device

  function clearWorld() {
    if (!world) return;
    scene.remove(world);
    world.traverse(object => object.geometry?.dispose());
    for (const material of materials) {
      material.map?.dispose();
      material.dispose();
    }
    materials.length = 0;
  }

  // A download can have thousands of packets per second. Only some of them are drawn.
  function choosePackets({ packets, nodes, speed }) {
    const last = {};
    return packets.filter(p => {
      if (!nodes[p.from] || !nodes[p.to]) return false;
      const line = p.from + ' ' + p.to;
      if (p.time - last[line] < MIN_GAP * speed) return false;
      last[line] = p.time;
      return true;
    });
  }

  function buildWorld() {
    clearWorld();
    world = new THREE.Group();
    scene.add(world);
    groups = [];
    curves = {};
    detours = {};
    locks = [];
    crystals = [];
    walls = [];
    const { nodes } = state.data;
    flying = choosePackets(state.data);
    extent = Math.max(...Object.values(nodes).map(n => Math.hypot(...n.pos)));
    labels = [...document.querySelectorAll('#labels button')];
    for (const [key, node] of Object.entries(nodes)) addNode(key, node);
    cards = flyingCards(state.data).filter(({ packet: p }) => nodes[p.from] && nodes[p.to]);
    for (const wall of portWalls(state.data)) if (nodes[wall.node]) addWall(wall);
    for (const { via, from, to } of flying) if (via) addDetour(via, from === 'you' ? to : from);
  }

  function addWall(wall) {
    const group = new THREE.Group();
    const [x, z] = state.data.nodes[wall.node].pos;
    group.position.set(x, 0, z);
    const { mesh, draw, spots } = addDoors(group, wall.node, wall);
    // Open ports are what the scan was looking for, so the first ones get their number.
    const signs = wall.doors.map((door, i) => ({ door, spot: spots[i] })).filter(({ door }) => door.open).slice(0, 3).map(({ door, spot }) => {
      const sign = newCard();
      setCard(sign, `port ${door.port} open`, wall.color);
      place(sign, spot.x * 1.12, 1.1, spot.z * 1.12);
      sign.visible = false;
      group.add(sign);
      return { sign, time: door.time };
    });
    world.add(group);
    walls.push({ ...wall, group, mesh, draw, signs, drawn: [] });
  }

  // Doors change only when their state does, so a frame costs almost nothing.
  function drawWalls(selectedNode) {
    const flash = 0.25 * state.data.speed;
    for (const wall of walls) {
      wall.group.visible = state.time >= wall.at - 0.6 * state.data.speed && (!selectedNode || selectedNode === 'you' || selectedNode === wall.node || state.data.findings[state.selected]?.kind === 'portscan');
      let changed = false;
      wall.doors.forEach(({ time, open }, i) => {
        const look = state.time < time ? 'waiting' : open ? 'open' : state.time < time + flash ? 'knocked' : 'closed';
        if (wall.drawn[i] === look) return;
        wall.drawn[i] = look;
        wall.draw(i, DOOR[look], look === 'open');
        changed = true;
      });
      if (changed) {
        wall.mesh.instanceMatrix.needsUpdate = true;
        wall.mesh.instanceColor.needsUpdate = true;
      }
      // The number stays as long as the scan is selected. Otherwise it makes room for what comes next.
      const isSelected = state.data.findings[state.selected]?.kind === 'portscan';
      const until = wall.doors.at(-1).time + 2.5 * state.data.speed;
      for (const { sign, time } of wall.signs) {
        sign.visible = state.time >= time && (isSelected || state.time < until);
        if (sign.visible) sizeCard(sign, 0.44);
      }
    }
  }

  // Traffic that goes through a device where it does not belong.
  function addDetour(via, other) {
    const name = `${via} ${other}`;
    const { nodes } = state.data;
    if (detours[name] || !nodes[via] || !nodes[other]) return;
    detours[name] = lineBetween(via, other);
    world.add(new THREE.Mesh(new THREE.TubeGeometry(detours[name], 60, 0.019, 8), glowing(via, { color: RED, opacity: 0.8 })));
  }

  // Lines run from edge to edge, so they never cross the devices themselves.
  function lineBetween(from, to) {
    const [a, b] = [from, to].map(key => new THREE.Vector3(state.data.nodes[key].pos[0], 0.1, state.data.nodes[key].pos[1]));
    const way = b.clone().sub(a).normalize();
    const start = a.addScaledVector(way, baseRadius(from));
    const end = b.addScaledVector(way, -baseRadius(to));
    const middle = start.clone().lerp(end, 0.5);
    middle.y = 0.9 + start.distanceTo(end) * 0.5;
    return new THREE.QuadraticBezierCurve3(start, middle, end);
  }

  function addNode(key, node) {
    const [x, z] = node.pos;
    const tone = node.bad ? RED : BLUE;
    const metal = solid(key, {
      color: node.bad ? 0x6a3a48 : 0x46546f, metalness: 0.75, roughness: 0.24, clearcoat: 1, clearcoatRoughness: 0.05,
    });
    const light = glowing(key, { color: tone });

    const group = new THREE.Group();
    group.position.set(x, 0, z);
    addBase(group, key, node, light);
    if (node.kind === 'laptop') addLaptop(group, key);
    // A device that answers like a website is drawn as a server.
    const isServer = node.kind === 'server' || (node.kind === 'device' && node.lock);
    if (isServer) addServer(group, key, metal, light);
    if (node.kind === 'router') addRouter(group, metal, light);
    if (!isServer && (node.kind === 'odd' || node.kind === 'device')) crystals.push(addCrystal(group, key, node));
    if (node.kind === 'program') addBoxes(group, 1, metal, light);
    if (node.kind === 'group' || node.kind === 'nearby') addBoxes(group, 3, metal, light);
    group.traverse(object => { object.userData.node = key; }); // so a click knows what it hit
    world.add(group);
    groups.push(group);

    if (key === 'you') return;
    const curve = curves[key] = lineBetween('you', key);
    world.add(new THREE.Mesh(new THREE.TubeGeometry(curve, 60, 0.019, 8), glowing(key, { color: tone, opacity: 0.8 })));
    if (node.lock) {
      const lock = padlock(key, node.lock === 'closed', tone);
      lock.position.copy(curve.getPoint(0.5));
      lock.position.y += 0.34;
      world.add(lock);
      locks.push(lock);
    }
  }

  /* cards: texts are drawn once and kept for a while */
  const textures = new Map(); // text → { texture, shape }
  function setCard(sprite, text, color) {
    const key = color + text;
    if (sprite.userData.key === key) return;
    let entry = textures.get(key);
    if (!entry) {
      entry = cardTexture(text, color);
      // Signs of open ports keep their own texture, so only textures of flying cards are thrown away.
      if (flyers.includes(sprite)) {
        textures.set(key, entry);
        if (textures.size > MAX_TEXTURES) {
          const [oldest, { texture }] = textures.entries().next().value;
          textures.delete(oldest);
          texture.dispose();
        }
      } else {
        register(sprite.material, null);
        sprite.material.userData.node = 'you'; // never fades
      }
    }
    sprite.userData.key = key;
    sprite.userData.shape = entry.shape;
    sprite.material.map = entry.texture;
    sprite.material.needsUpdate = true;
  }

  const cardPoint = new THREE.Vector3();
  function sizeCard(sprite, wanted) {
    const distance = sprite.getWorldPosition(cardPoint).distanceTo(camera.position);
    const pixel = 2 * Math.tan(camera.fov / 2 * Math.PI / 180) * distance / height;
    const size = Math.max(wanted, CARD_PIXELS * pixel);
    sprite.scale.set(size * sprite.userData.shape, size, 1);
  }

  const flyers = Array.from({ length: 6 }, () => {
    const sprite = newCard();
    sprite.visible = false;
    scene.add(sprite);
    return sprite;
  });

  function drawCards(selectedNode) {
    const flight = FLIGHT_TIME * 1.7 * state.data.speed; // slower than a packet, so it can be read
    let used = 0;
    for (const { packet: p, text, color } of cards) {
      const progress = (state.time - p.time) / flight;
      const other = p.from === 'you' ? p.to : p.from;
      if (progress < 0 || progress > 1 || !curves[other] || used === flyers.length) continue;
      if (selectedNode && selectedNode !== 'you' && other !== selectedNode) continue;
      const sprite = flyers[used++];
      setCard(sprite, text, color);
      curves[other].getPoint(p.from === 'you' ? progress : 1 - progress, sprite.position);
      sprite.position.y += 0.55;
      sizeCard(sprite, text.startsWith('password') ? 0.6 : 0.46);
      sprite.material.opacity = Math.min(1, progress * 8, (1 - progress) * 8);
      sprite.visible = true;
    }
    for (; used < flyers.length; used++) flyers[used].visible = false;
  }

  /* packets: a fixed set of balls that is reused all the time */
  const packetShape = new THREE.SphereGeometry(0.085, 16, 16);
  const normalColor = linear(0xe6efff);
  const badColor = linear(0xff5a6a);
  const balls = Array.from({ length: MAX_PACKETS }, () => {
    const mesh = new THREE.Mesh(packetShape, new THREE.MeshBasicMaterial({ color: 0xffffff, toneMapped: false }));
    mesh.visible = false;
    scene.add(mesh);
    return mesh;
  });

  // Position of the first packet at or after this time. Halving the range each step
  // is much faster than checking every packet in every frame.
  function firstFrom(time) {
    let low = 0;
    let high = flying.length;
    while (low < high) {
      const middle = (low + high) >> 1;
      if (flying[middle].time < time) low = middle + 1;
      else high = middle;
    }
    return low;
  }

  function drawPackets(selectedNode) {
    const { findings, speed } = state.data;
    const flight = FLIGHT_TIME * speed;
    const inFlight = flying.slice(firstFrom(state.time - flight), firstFrom(state.time));
    // The packet chosen in the list may have been left out above, but it should be visible.
    if (state.packet && !inFlight.includes(state.packet)) inFlight.unshift(state.packet);

    let used = 0;
    for (const p of inFlight) {
      const progress = (state.time - p.time) / flight;
      const outgoing = p.from === 'you';
      const other = outgoing ? p.to : p.from;
      if (progress < 0 || progress > 1 || !curves[other] || used >= balls.length) continue;
      const mesh = balls[used++];
      mesh.visible = !selectedNode || selectedNode === 'you' || other === selectedNode || p.via === selectedNode;
      const way = outgoing ? progress : 1 - progress;
      const detour = p.via && detours[`${p.via} ${other}`];
      if (!detour) curves[other].getPoint(way, mesh.position);
      else if (way < 0.5) curves[p.via].getPoint(way * 2, mesh.position);
      else detour.getPoint(way * 2 - 1, mesh.position);
      mesh.material.color = p.finding ? badColor : normalColor;
      const finding = findings[p.finding];
      const isPassword = finding?.kind === 'password' && p.time === finding.at;
      mesh.scale.setScalar(isPassword ? 2.3 : 1);
    }
    for (; used < balls.length; used++) balls[used].visible = false;
  }
  /* camera */
  let width = 1;
  let height = 1;
  let narrow = false;
  let goal = null; // where the camera is flying to

  const baseDistance = () => (extent > 6.5 ? extent / 5.8 : 1) * (narrow
    ? 18 * Math.max(1, 1.35 / (width / height))
    : 19 * Math.max(1, 1.45 / ((width - 350) / (height - 120))));

  const hasFew = () => Object.keys(state.data.nodes).length <= FEW_PLACES;

  // With a few devices everything, or the selected pair, is centred and fills the free space.
  function viewOfFew(node, id) {
    const shown = Object.entries(state.data.nodes).filter(([key]) => !node || id === 'you' || key === 'you' || key === id);
    const places = shown.map(([key, { pos: [x, z] }]) => ({ x, z, radius: baseRadius(key) }));
    const middle = middleOf(places);
    const targetY = 0.9;
    // The free space in pixels: without the panel, the header, the timeline and the names above the devices.
    const [freeWidth, freeHeight] = narrow ? [width - 28, height - 150] : [width - 430, height - 300];
    const tan = Math.tan(camera.fov / 2 * Math.PI / 180) / height;
    const distance = distanceToFit(places, middle, {
      height: 2.3, targetY, polar: controls.getPolarAngle(),
      tanX: Math.max(freeWidth, 100) * tan, tanY: Math.max(freeHeight, 100) * tan,
    });
    return { target: new THREE.Vector3(middle[0], targetY, middle[1]), distance };
  }

  // Where the camera should look and from how far away.
  function wantedView() {
    const id = state.selected && nodeOf(state.selected);
    const node = id && state.data.nodes[id];
    if (hasFew()) return viewOfFew(node, id);
    return {
      target: node ? new THREE.Vector3(node.pos[0] * 0.52, 0.6, node.pos[1] * 0.52) : new THREE.Vector3(0, 0.3, 0),
      distance: baseDistance() * (node && id !== 'you' ? 0.66 : 1),
    };
  }

  function focusSelection() {
    const id = state.selected && nodeOf(state.selected);
    const { target, distance } = wantedView();
    const offset = camera.position.clone().sub(controls.target).setLength(distance);
    goal = { target, position: target.clone().add(offset) };
    controls.autoRotate = !reducedMotion && !state.selected;

    const showAll = !id || id === 'you';
    for (const { userData } of materials) {
      const visible = showAll || userData.node === id || userData.node === 'you';
      userData.target = (visible ? 1 : 0.2) * userData.opacity;
    }
    for (const label of labels) {
      const key = label.dataset.node;
      label.classList.toggle('on', key === id);
      label.classList.toggle('dim', !showAll && key !== id && key !== 'you');
    }
  }

  function resize() {
    width = stage.clientWidth;
    height = stage.clientHeight;
    narrow = innerWidth <= 820;
    renderer.setSize(width, height, false);
    camera.aspect = width / height;
    // Shift the picture so the panel does not cover the map.
    if (narrow) camera.setViewOffset(width, height, 0, hasFew() ? -36 : -14, width, height);
    else camera.setViewOffset(width, height, -175, 38, width, height);
    camera.updateProjectionMatrix();
    const { target, distance } = wantedView();
    const offset = camera.position.clone().sub(controls.target).setLength(distance);
    controls.target.copy(target);
    camera.position.copy(target).add(offset);
    goal = null;
  }

  /* mouse and touch */
  let pressedAt = null;
  canvas.addEventListener('pointerdown', e => {
    goal = null;
    controls.autoRotate = false;
    pressedAt = [e.clientX, e.clientY];
  });
  canvas.addEventListener('wheel', () => { goal = null; }, { passive: true });
  canvas.addEventListener('pointerup', e => {
    // A longer move means the person was rotating the map, not clicking.
    if (!pressedAt || Math.hypot(e.clientX - pressedAt[0], e.clientY - pressedAt[1]) > 6) return;
    const box = canvas.getBoundingClientRect();
    const point = new THREE.Vector2((e.clientX - box.left) / box.width * 2 - 1, 1 - (e.clientY - box.top) / box.height * 2);
    const ray = new THREE.Raycaster();
    ray.setFromCamera(point, camera);
    const hit = ray.intersectObjects(groups, true)[0];
    if (hit) selectNode(hit.object.userData.node);
    else if (state.selected) select('');
  });

  /* labels follow their devices */
  const labelPoint = new THREE.Vector3();
  function drawLabels() {
    for (const label of labels) {
      const node = state.data.nodes[label.dataset.node];
      labelPoint.set(node.pos[0], node.kind === 'laptop' ? 2.3 : 1.95, node.pos[1]).project(camera);
      const margin = label.offsetWidth / 2 + 4;
      const x = Math.max(margin, Math.min(width - margin, (labelPoint.x + 1) / 2 * width));
      const y = (1 - labelPoint.y) / 2 * height;
      label.style.transform = `translate(${x}px,${y}px) translate(-50%,-100%)`;
    }
  }

  /* one frame */
  let last = performance.now();
  function frame(now) {
    const dt = Math.min(0.05, (now - last) / 1000); // seconds since the last frame
    last = now;

    if (state.playing) {
      state.time += dt * state.data.speed;
      if (state.time >= state.data.length) state.time = 0;
      drawTime();
    }
    if (goal) {
      const step = reducedMotion ? 1 : 1 - Math.exp(-dt * 4.5);
      controls.target.lerp(goal.target, step);
      camera.position.lerp(goal.position, step);
      if (camera.position.distanceTo(goal.position) < 0.02) goal = null;
    }
    controls.update();

    for (const material of materials) {
      const difference = material.userData.target - material.opacity;
      if (Math.abs(difference) > 0.004) material.opacity += difference * Math.min(1, dt * 8);
    }
    const selectedNode = state.selected && nodeOf(state.selected);
    drawPackets(selectedNode);
    drawCards(selectedNode);
    drawWalls(selectedNode);
    for (const lock of locks) lock.quaternion.copy(camera.quaternion);
    if (!reducedMotion) for (const crystal of crystals) crystal.rotation.y += dt * 0.5;

    renderer.render(scene, camera);
    drawLabels();
    requestAnimationFrame(frame);
  }

  buildWorld();
  onDataChange(() => {
    buildWorld();
    const { x, y, z } = camera.position;
    const target = controls.target.clone();
    resize(); // the free space depends on the number of devices
    camera.position.set(x, y, z); // but fly there instead of jumping
    controls.target.copy(target);
    focusSelection();
  });
  new ResizeObserver(resize).observe(stage);
  resize();
  onSelectionChange(focusSelection);
  focusSelection();
  requestAnimationFrame(frame);
}
