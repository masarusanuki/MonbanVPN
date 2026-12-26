// 再送ボタンの待ち時間を表示する
document.querySelectorAll("button[data-wait]").forEach((b) => {
  const label = b.textContent;
  let left = Number(b.dataset.wait);
  b.disabled = true;
  const tick = () => {
    if (left <= 0) { b.disabled = false; b.textContent = label; return; }
    b.textContent = `${label} (${left} 秒後)`;
    left -= 1;
    setTimeout(tick, 1000);
  };
  tick();
});
