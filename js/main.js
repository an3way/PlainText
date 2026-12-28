// Starting point: draw the panels first, then the 3D map.
import { startUi, showMapError } from './ui.js';
import { startOpening } from './open.js';
import { startScene } from './scene.js';

startUi();
startOpening();
try {
  startScene();
} catch (err) {
  // No WebGL: the findings and the packet list still work without the map.
  console.error(err);
  showMapError();
}
