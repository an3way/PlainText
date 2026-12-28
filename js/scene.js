// The 3D map: devices, connections and flying packets.
import * as THREE from '../vendor/three/three.module.js';
import { OrbitControls } from '../vendor/three/OrbitControls.js';
import { GLTFLoader } from '../vendor/three/GLTFLoader.js';
import { flyingCards, portGrids } from './attacks.js';
import { distanceToFit, middleOf } from './camera.js';
import { $, el } from './state.js';
import { state, reducedMotion, onSelectionChange, onDataChange, select, selectNode, nodeOf, drawTime } from './ui.js';

const RED = 0xff4a5c;
const BLUE = 0x5c9bff;
const FLIGHT_TIME = 1.1; // seconds a packet needs to cross its line
const CHIP_TIME = 2.2;   // seconds a readable text needs, slower than a packet
const MIN_GAP = 0.1;     // seconds between two packets on the same line and in the same direction
const MAX_PACKETS = 300; // packets visible at the same time

const LABEL_HEIGHTS = { laptop: 2.62, server: 1.85, router: 1.85 }; // the others depend on their model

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
  texture.flipY = false; // models count from the top
  texture.anisotropy = 8;
  return texture;
}

/* ---------- devices ---------- */
// All devices are models from Blender, see tools/make-laptop.py and tools/make-devices.py.
const models = {};
const shared = new Set(); // shapes that belong to the models
export async function loadModels() {
  const loader = new GLTFLoader();
  const files = await Promise.all(['laptop', 'devices'].map(name => loader.loadAsync(`models/${name}.glb`)));
  for (const { scene } of files) scene.traverse(part => { if (part.isMesh) shared.add(part.geometry); });
  models.laptop = files[0].scene;
  for (const model of files[1].scene.children) models[model.name] = model;
}

// A copy of a model with its own materials, because they fade together with the device.
// "tint" and "light" get their colour here, it depends on the findings.
function copyOf(name, key, { tint, light } = {}) {
  const model = models[name].clone();
  model.position.set(0, 0, 0);
  const own = new Map();
  const ownMaterial = material => {
    if (material.name === 'screen') return glowing(key, { map: screenTexture() });
    if (material.name === 'light' && light) return light;
    const copy = register(material.clone(), key);
    copy.transparent = true;
    if (material.name === 'tint' && tint !== undefined) copy.color = linear(tint);
    if (copy.metalness < 0.5) copy.envMapIntensity = 0.45; // black parts stay black
    return copy;
  };
  model.traverse(part => {
    if (!part.isMesh) return;
    if (!own.has(part.material)) own.set(part.material, ownMaterial(part.material));
    part.material = own.get(part.material);
  });
  return model;
}

const FLOOR = 0.09; // height of the glass bases

// Shadow sizes fit the outlines of the models.
const SHADOWS = { laptop: [3.3, 2.5], server: [1.85, 1.6], router: [2.2, 1.6], box: [1.6, 1.45] };

function addDevice(group, name, key, colors, { x = 0, z = 0, scale = 1 } = {}) {
  const [shadowWidth, shadowDepth] = SHADOWS[name];
  const model = copyOf(name, key, colors);
  model.scale.setScalar(scale);
  group.add(
    place(contactShadow(key, shadowWidth * scale, shadowDepth * scale), x, FLOOR + 0.007, z),
    place(model, x, FLOOR + (name === 'laptop' ? 0.025 : 0), z));
}

// A soft shadow where a device touches its base. Without it the device seems to float.
function contactShadow(key, shadowWidth, shadowDepth) {
  const canvas = document.createElement('canvas');
  canvas.width = canvas.height = 128;
  const ctx = canvas.getContext('2d');
  const gradient = ctx.createRadialGradient(64, 64, 20, 64, 64, 64);
  gradient.addColorStop(0, 'rgba(0,0,0,.85)');
  gradient.addColorStop(0.6, 'rgba(0,0,0,.5)');
  gradient.addColorStop(1, 'rgba(0,0,0,0)');
  ctx.fillStyle = gradient;
  ctx.fillRect(0, 0, 128, 128);
  const shadow = new THREE.Mesh(new THREE.PlaneGeometry(shadowWidth, shadowDepth), glowing(key, { map: new THREE.CanvasTexture(canvas), depthWrite: false }));
  shadow.rotation.x = -Math.PI / 2;
  return shadow;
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
  let flying; // the packets that are drawn, sorted by time
  let grids = []; // port scans
  let cards; // readable data on its way
  let extent; // distance of the outermost device

  function clearWorld() {
    if (!world) return;
    scene.remove(world);
    // The shapes of the models stay, the next file uses them again.
    world.traverse(object => { if (!shared.has(object.geometry)) object.geometry?.dispose(); });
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
    const { nodes } = state.data;
    flying = choosePackets(state.data);
    extent = Math.max(...Object.values(nodes).map(n => Math.hypot(...n.pos)));
    labels = [...document.querySelectorAll('#labels button')];
    for (const [key, node] of Object.entries(nodes)) addNode(key, node);
    cards = flyingCards(state.data).filter(({ packet: p }) => curves[p.from === 'you' ? p.to : p.from]);
    buildGrids();
    for (const { via, from, to } of flying) if (via) addDetour(via, from === 'you' ? to : from);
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
    const light = glowing(key, { color: tone });

    const group = new THREE.Group();
    group.position.set(x, 0, z);
    addBase(group, key, node, light);
    const colors = { tint: node.bad ? 0x8a5562 : 0x65759a, light };
    if (node.kind === 'laptop') addDevice(group, 'laptop', key, colors, { z: 0.12 });
    // A device that answers like a website is drawn as a server.
    else if (node.kind === 'server' || (node.kind === 'device' && node.lock)) addDevice(group, 'server', key, colors);
    else if (node.kind === 'router') addDevice(group, 'router', key, colors);
    else if (node.kind === 'program') addDevice(group, 'box', key, colors);
    else if (node.kind === 'group' || node.kind === 'nearby') {
      for (const [x, z] of [[0, -0.55], [-0.5, 0.35], [0.5, 0.35]]) addDevice(group, 'box', key, colors, { x, z, scale: 0.6 });
    } else addDevice(group, 'box', key, { ...colors, tint: 0x1c202b }); // nobody knows what it is
    group.traverse(object => { object.userData.node = key; }); // so a click knows what it hit
    world.add(group);
    groups.push(group);

    if (key === 'you') return;
    const curve = curves[key] = lineBetween('you', key);
    world.add(new THREE.Mesh(new THREE.TubeGeometry(curve, 60, 0.019, 8), glowing(key, { color: tone, opacity: 0.8 })));
    if (node.lock) {
      const lock = copyOf(`lock-${node.lock === 'closed' ? 'closed' : 'open'}`, key, { tint: tone });
      lock.position.copy(curve.getPoint(0.5));
      lock.position.y += 0.34;
      world.add(lock);
      locks.push(lock);
    }
  }

  /* what attacks look like: small glass cards over the map */
  const chip = el('p', { className: 'chip' });
  $('overlay').append(chip);
  const chipPoint = new THREE.Vector3();

  const isShown = (node, selectedNode) => !selectedNode || selectedNode === 'you' || selectedNode === node;

  // Only the newest text is shown, so there is never more than one to read.
  function drawChip(selectedNode) {
    const flight = CHIP_TIME * state.data.speed;
    const card = cards.findLast(({ packet: { time, from, to } }) =>
      time <= state.time && time > state.time - flight && isShown(from === 'you' ? to : from, selectedNode));
    chip.classList.toggle('on', Boolean(card));
    if (!card) return;
    const { packet: p, text } = card;
    if (chip.textContent !== text) chip.textContent = text;
    const progress = (state.time - p.time) / flight;
    const eased = progress * progress * (3 - 2 * progress);
    curves[p.from === 'you' ? p.to : p.from].getPoint(p.from === 'you' ? eased : 1 - eased, chipPoint);
    placeAbove(chip, chipPoint, narrow ? -70 : -52); // high enough to leave the padlock visible
  }

  function placeAbove(element, point, offset) {
    point.project(camera);
    const margin = element.offsetWidth / 2 + 8;
    const x = Math.max(margin, Math.min(width - margin, (point.x + 1) / 2 * width));
    const lowest = height - (offset < 0 ? 0 : element.offsetHeight + 6); // stays inside the map
    const y = Math.min(lowest, (1 - point.y) / 2 * height + offset);
    element.style.transform = `translate(${x}px,${y}px) translate(-50%,${offset < 0 ? -100 : 0}%)`;
  }

  // One dot for each port. They light up in the order in which they were tried.
  function buildGrids() {
    for (const { card } of grids) card.remove();
    grids = portGrids(state.data).filter(grid => state.data.nodes[grid.node]).map(grid => {
      const dots = grid.ports.map(() => el('i'));
      const result = el('p');
      const card = el('div', { className: 'ports' }, el('div', { className: 'dots' }, ...dots), result);
      $('overlay').append(card);
      return { ...grid, card, dots, result, tried: -1 };
    });
  }

  function drawGrids(selectedNode) {
    const isSelected = state.data.findings[state.selected]?.kind === 'portscan';
    for (const grid of grids) {
      const { at, node, ports, card, dots, result } = grid;
      const until = ports.at(-1).time + 3.5 * state.data.speed;
      const isOn = state.time >= at && (isSelected || state.time < until) && isShown(node, selectedNode);
      card.classList.toggle('on', isOn);
      if (!isOn) continue;
      const tried = ports.filter(port => port.time <= state.time).length;
      if (tried !== grid.tried) {
        grid.tried = tried;
        dots.forEach((dot, i) => { dot.className = i >= tried ? '' : ports[i].open ? 'open' : 'closed'; });
        const open = ports.slice(0, tried).filter(port => port.open).map(port => port.port);
        const list = open.slice(0, 3).join(', ') + (open.length > 3 ? ` and ${open.length - 3} more` : '');
        result.textContent = tried < ports.length ? 'Trying ports' : open.length ? `Open: port ${list}` : 'All closed';
        if (tried < ports.length && open.length) result.textContent = `Open: port ${list}`;
      }
      const [x, z] = state.data.nodes[node].pos;
      placeAbove(card, chipPoint.set(x, 0, z), 46);
    }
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
    const [freeWidth, freeHeight] = narrow ? [width - 28, height - 150] : [width - 430 - (isTouring() ? TOUR_WIDTH : 0), height - 300];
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

  // While the tour is open, its card takes the right side.
  const TOUR_WIDTH = 422;
  const isTouring = () => !narrow && $('app').classList.contains('touring');
  let shift = [0, 0]; // moves the picture, so the panel and the tour do not cover the map
  const wantedShift = () => narrow ? [0, hasFew() ? -36 : -14] : [isTouring() ? TOUR_WIDTH / 2 - 175 : -175, 38];

  function resize() {
    width = stage.clientWidth;
    height = stage.clientHeight;
    narrow = innerWidth <= 820;
    renderer.setSize(width, height, false);
    camera.aspect = width / height;
    shift = wantedShift();
    camera.setViewOffset(width, height, ...shift, width, height);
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
      labelPoint.set(node.pos[0], LABEL_HEIGHTS[node.kind] ?? (node.lock ? 1.85 : 1.25), node.pos[1]).project(camera);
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
    const wanted = wantedShift();
    if (Math.abs(wanted[0] - shift[0]) > 0.5) {
      const step = reducedMotion ? 1 : 1 - Math.exp(-dt * 4.5);
      shift = shift.map((value, i) => value + (wanted[i] - value) * step);
      camera.setViewOffset(width, height, ...shift, width, height);
    }

    for (const material of materials) {
      const difference = material.userData.target - material.opacity;
      if (Math.abs(difference) > 0.004) material.opacity += difference * Math.min(1, dt * 8);
    }
    const selectedNode = state.selected && nodeOf(state.selected);
    drawPackets(selectedNode);
    drawChip(selectedNode);
    drawGrids(selectedNode);
    for (const lock of locks) lock.quaternion.copy(camera.quaternion);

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
