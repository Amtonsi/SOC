(() => {
  const root = document.getElementById('performance')
  if (!root) return
  const field = key => root.querySelector('#perf-' + key)
  const slider = field('range')
  const minutes = Number(slider.max)
  const plots = Array.from(root.querySelectorAll('.perf-figure'))
  const buttons = Array.from(root.querySelectorAll('button[data-chart]'))
  const format = new Intl.NumberFormat('ru-RU', { maximumFractionDigits: 3 })
  let picked

  function show(minute) {
    const position = Math.max(1, Math.min(minutes, minute))
    const index = position - 1
    const point = picked.querySelector('polyline').points.getItem(index)
    const cursor = picked.querySelector('.perf-mark')
    cursor.style.left = point.x / 10 + '%'
    cursor.style.setProperty('--dot', point.y / 2 + '%')
    cursor.hidden = false
    slider.value = String(position)
    const raw = picked.dataset.values.split(' ')[index]
    const value = format.format(Number(raw)) + ' ' + picked.dataset.unit
    const line = 'Минута ' + position + ' из ' + minutes + ' · ' + value
    field('live').textContent = line
    slider.setAttribute('aria-valuetext', line)
  }

  function choose(key) {
    picked = plots.find(plot => plot.dataset.key === key)
    plots.forEach(plot => { plot.hidden = picked !== plot })
    buttons.forEach(btn => btn.setAttribute('aria-pressed', String(btn.dataset.chart === key)))
    show(Number(slider.value))
  }

  for (const plot of plots) {
    const svg = plot.querySelector('svg')
    svg.addEventListener('click', event => {
      const rect = svg.getBoundingClientRect()
      show(1 + Math.round((minutes - 1) * (event.clientX - rect.left) / rect.width))
    })
  }
  for (const btn of buttons) btn.addEventListener('click', () => choose(btn.dataset.chart))
  field('peak').addEventListener('click', () => show(Number(picked.dataset.peak)))
  slider.addEventListener('input', () => show(Number(slider.value)))
  choose('http')
  field('choices').hidden = field('actions').hidden = false
})()
