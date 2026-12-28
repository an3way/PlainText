// Starting point: draw the panels first, then the 3D map.
import { startUi, showMapError } from './ui.js';
import { startOpening } from './open.js';
import { loadModels, startScene } from './scene.js';

startUi();
startOpening();
try {
  await loadModels();
  startScene();
} catch (err) {
  // No WebGL or no model: the findings and the packet list still work without the map.
  console.error(err);
  showMapError();
}
