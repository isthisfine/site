// Line icons for the CVE blocks, drawn with createElementNS (no sprite, no icon font).
// Each icon is a list of shapes in a 24x24 box: a string is a <path d>, otherwise [tag, attrs].
const SHAPES = {
  'terminal': [["rect", {"x":"3","y":"4","width":"18","height":"16","rx":"2"}], "M7 9l3 3-3 3M12 15h5"],
  'arrow-up': ["M12 19V5M6 11l6-6 6 6M5 21h14"],
  'eye': ["M2 12s3.5-7 10-7 10 7 10 7-3.5 7-10 7S2 12 2 12z", ["circle", {"cx":"12","cy":"12","r":"3"}]],
  'pencil': ["M4 20h4L19 9l-4-4L4 16v4zM13.5 6.5l4 4"],
  'ban': [["circle", {"cx":"12","cy":"12","r":"9"}], "M5.6 5.6l12.8 12.8"],
  'unlock': [["rect", {"x":"4","y":"11","width":"16","height":"10","rx":"2"}], "M8 11V7a4 4 0 0 1 7.5-2"],
  'package': ["M12 3l8 4.5v9L12 21l-8-4.5v-9L12 3zM4 7.5l8 4.5 8-4.5M12 12v9"],
  'globe': [["circle", {"cx":"12","cy":"12","r":"9"}], "M3 12h18M12 3a14 14 0 0 1 0 18M12 3a14 14 0 0 0 0 18"],
  'user': [["circle", {"cx":"12","cy":"8","r":"4"}], "M4 21a8 8 0 0 1 16 0"],
  'wifi': ["M2 9a15 15 0 0 1 20 0M5 12.5a10 10 0 0 1 14 0M8.5 16a5 5 0 0 1 7 0", ["circle", {"cx":"12","cy":"19.5","r":"1"}]],
  'laptop': [["rect", {"x":"4","y":"5","width":"16","height":"11","rx":"1.5"}], "M2 19h20"],
  'plug': ["M9 2v6M15 2v6M6 8h12v4a6 6 0 0 1-12 0V8zM12 18v4"],
  'cursor': ["M5 3l14 7-6 2-2 6L5 3z"],
  'cursor-off': ["M5 3l14 7-6 2-2 6L5 3zM3 21L21 3"],
  'clock': [["circle", {"cx":"12","cy":"12","r":"9"}], "M12 7v5l3 2"],
  'flask': ["M9 3h6M10 3v6L4.5 19a1.5 1.5 0 0 0 1.3 2h12.4a1.5 1.5 0 0 0 1.3-2L14 9V3M7 15h10"],
  'target': [["circle", {"cx":"12","cy":"12","r":"9"}], ["circle", {"cx":"12","cy":"12","r":"5"}], ["circle", {"cx":"12","cy":"12","r":"1"}]],
  'shield': ["M12 3l8 3v6c0 4.5-3.4 8.2-8 9-4.6-.8-8-4.5-8-9V6l8-3zM8.5 12l2.5 2.5 4.5-5"],
  'alert': ["M12 3L2 20h20L12 3zM12 10v4M12 17v.5"],
  'megaphone': ["M3 10v4h4l8 5V5L7 10H3zM18 9a4 4 0 0 1 0 6"],
  'chevron': ["M6 9l6 6 6-6"],
  'copy': [["rect", {"x":"8","y":"8","width":"12","height":"12","rx":"2"}], "M16 8V5a1 1 0 0 0-1-1H5a1 1 0 0 0-1 1v10a1 1 0 0 0 1 1h3"],
};
const NS = 'http://www.w3.org/2000/svg';

export function icon(name, cls = 'icon') {
  const svg = document.createElementNS(NS, 'svg');
  svg.setAttribute('class', cls);
  svg.setAttribute('viewBox', '0 0 24 24');
  svg.setAttribute('aria-hidden', 'true');
  svg.setAttribute('focusable', 'false');
  for (const s of SHAPES[name] ?? SHAPES.shield) {
    const [tag, attrs] = typeof s === 'string' ? ['path', { d: s }] : s;
    const el = document.createElementNS(NS, tag);
    for (const [k, v] of Object.entries(attrs)) el.setAttribute(k, v);
    svg.append(el);
  }
  return svg;
}
