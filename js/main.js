// Starting point: draw the panels first, then the 3D map.
import { startUi, showMapError } from './ui.js';
import { startOpening } from './open.js';
import { prepareTour, startTour } from './tour.js';
import { loadModels, startScene } from './scene.js';

startUi(startTour);
startOpening();
prepareTour();
try {
  await loadModels();
  startScene();
} catch (err) {
  // No WebGL or no model: the findings and the packet list still work without the map.
  console.error(err);
  showMapError();
}
