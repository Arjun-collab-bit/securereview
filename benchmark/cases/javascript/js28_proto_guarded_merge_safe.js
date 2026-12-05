function deepMerge(target, source) {
  for (const key in source) {
    if (key === "__proto__" || key === "constructor" || !Object.prototype.hasOwnProperty.call(source, key)) continue;
    if (typeof source[key] === "object" && source[key] !== null) {
      target[key] = deepMerge(target[key] || {}, source[key]);
    } else {
      target[key] = source[key];
    }
  }
  return target;
}

module.exports = { deepMerge };
