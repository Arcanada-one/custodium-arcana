// Synthetic, secret-free program. Pure planning: the host performs every call.
function step(input, state) {
  var size = input.page_size || 50;
  if (state.round === 0) return plan({ titles: [], seen: [] }, input, size, null);
  var memo = state.memo;
  var page = state.results[0];
  for (var i = 0; i < page.items.length && memo.titles.length < input.limit; i++) memo.titles.push(page.items[i].title);
  var next = page.next_cursor;
  if (next === null || memo.titles.length >= input.limit) {
    return { result: { project_id: input.project_id, titles: memo.titles, complete: next === null, continuation: next } };
  }
  if (memo.seen.indexOf(next) >= 0) throw new Error("upstream repeated a cursor");
  memo.seen.push(next);
  return plan(memo, input, size, next);
}
function plan(memo, input, size, cursor) {
  var args = { state: input.state, limit: Math.min(size, input.limit - memo.titles.length) };
  if (cursor !== null) args.cursor = cursor;
  return { calls: [{ interface: "items.list/1", project_id: input.project_id, args: args }], memo: memo };
}
