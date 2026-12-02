// Synthetic design example. The host supplies the constrained capability proxy.
// This is not a standalone executable and has no network or credential access.
async function main(input, capabilities) {
  const tasks = await capabilities.invoke("demo.tasks.list", {
    state: input.state,
  });
  return tasks.map(({ id, title }) => ({ id, title }));
}
