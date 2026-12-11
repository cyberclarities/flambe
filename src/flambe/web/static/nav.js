// Remember whether each sidebar group was left open or closed, per browser, as Skerry does.
// A group holding the page you are on always stays open. Storage can be unavailable
// (private windows, blocked site data); the menu works without it.
document.querySelectorAll('#sidebar details.nav-group').forEach(function (group) {
  var key = 'flambe.nav.' + group.id;
  try {
    if (group.dataset.keepOpen !== 'yes' && localStorage.getItem(key) === 'closed') { group.open = false; }
  } catch (e) {}
  // Save on the click, not on 'toggle': the browser also fires 'toggle' when a page
  // loads with the group open, which would overwrite the choice on every visit.
  group.querySelector('summary').addEventListener('click', function () {
    try { localStorage.setItem(key, group.open ? 'closed' : 'open'); } catch (e) {}
  });
});
