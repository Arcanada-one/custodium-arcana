// Synthetic write program.
function step(input, state) {
  if (state.round === 0) {
    return { calls: [{ interface: "items.create/1", project_id: input.project_id, args: { title: input.title } }] };
  }
  return { result: state.results[0] };
}
