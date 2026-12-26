async function run(dir) {
  const out = await exec(`ls ${dir}`);
  return out;
}
