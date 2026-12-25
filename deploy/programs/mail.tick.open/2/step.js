// Custodium pure-step/1 program: mail.tick.open r2 (replaces r1)
// The fixed reads of a mail tick, before the model judges: unread counts, unread direct letters (peek, nothing is
// marked read), the threads they belong to, and the card with its newest comments, in one compact answer.
// The host raises on a refused, stale or failed call, so this program never receives a refusal as a result.
// peek_direct answers the oldest unread letters first. With more unread letters than the limit it would hide every new
// letter, so then the newest direct letters are read from get_history instead (letters_source "newest_direct").
// It raises nothing itself: an answer of an unexpected shape gives status "failed".

function isObj(v) { return v !== null && typeof v === "object" && !Array.isArray(v); }
function isInt(v) { return typeof v === "number" && Math.floor(v) === v; }
function str(v) { return typeof v === "string" ? v : ""; }
function pick(v, d) { return v === undefined ? d : v; }

function failed(reason) { return { result: { status: "failed", marks_read: false, reason: reason } }; }

// Cuts a text to the per-item limit and to what is left of the total. Never splits a surrogate pair.
function cutText(text, perItem, budget) {
  var s = str(text);
  var max = Math.min(perItem, Math.max(0, budget.left));
  var cut = s.length > max;
  if (cut) {
    s = s.slice(0, max);
    var last = s.charCodeAt(s.length - 1);
    if (last >= 0xd800 && last <= 0xdbff) s = s.slice(0, -1);
  }
  budget.left -= s.length;
  return { text: s, cut: cut, chars: str(text).length };
}

function letter(m, perItem, budget) {
  var b = cutText(m.body, perItem, budget);
  return {
    id: m.id, from: str(m.from_agent), to: str(m.to_agent) || null, channel: str(m.channel), kind: str(m.kind),
    thread_id: isInt(m.thread_id) ? m.thread_id : null, in_reply_to: isInt(m.in_reply_to) ? m.in_reply_to : null,
    created_at: str(m.created_at), body: b.text, body_cut: b.cut, body_chars: b.chars, answered: null
  };
}

function threadKey(m) {
  if (isInt(m.thread_id) && m.thread_id !== m.id) return m.thread_id;
  if (isInt(m.in_reply_to)) return isInt(m.thread_id) ? m.thread_id : m.in_reply_to;
  return null;
}

function step(input, state) {
  var limit = pick(input.limit, 10);
  var maxThreads = pick(input.max_threads, 5);
  var perItem = pick(input.body_chars, 1500);
  var threadTail = pick(input.thread_messages, 6);
  var commentLimit = pick(input.comments, 5);
  var mail = input.mail_project_id;

  if (state.round === 0) {
    var calls = [
      { interface: "mail.mailbox.unread_count/1", project_id: mail, args: {} },
      { interface: "mail.mailbox.peek_direct/1", project_id: mail, args: { limit: limit } }
    ];
    if (input.task_id !== undefined) {
      calls.push({ interface: "muneral.task.get/1", project_id: input.card_project_id,
                   args: { task_id: input.task_id } });
      if (commentLimit > 0) {
        calls.push({ interface: "muneral.task.comments.list/1", project_id: input.card_project_id,
                     args: { task_id: input.task_id, page: 1, limit: commentLimit } });
      }
    }
    return { calls: calls, memo: { phase: "read" } };
  }

  if (state.memo.phase !== "threads") {
    var first = state.memo.phase === "newest" ? state.memo.first : state.results;
    var counts = first[0];
    var peek = first[1];
    if (!isObj(counts) || !isInt(counts.total) || !isInt(counts.direct)) return failed("unread_count: unexpected shape");
    if (!isObj(peek) || !Array.isArray(peek.messages)) return failed("peek_direct: unexpected shape");
    if (peek.messages.length > limit) return failed("peek_direct: more letters than the limit");

    var list = peek.messages;
    var source = "unread";
    if (state.memo.phase === "newest") {
      list = state.results[0];
      source = "newest_direct";
      if (!Array.isArray(list)) return failed("get_history: unexpected shape");
      if (list.length > limit) return failed("get_history: more letters than the limit");
    } else if (counts.direct > limit) {
      return {
        calls: [{ interface: "mail.mailbox.get_history/1", project_id: mail,
                  args: { direct_only: true, limit: limit } }],
        memo: { phase: "newest", first: [counts, { agent: peek.agent, messages: [] }].concat(first.slice(2)) }
      };
    }

    var budget = { left: pick(input.total_chars, 40000) };
    var letters = [];
    var wanted = [];
    var groups = {};
    for (var i = 0; i < list.length; i++) {
      var m = list[i];
      if (!isObj(m) || !isInt(m.id) || typeof m.body !== "string") return failed(source + ": malformed letter");
      letters.push(letter(m, perItem, budget));
      var key = threadKey(m);
      if (key !== null) {
        if (!groups[key]) { groups[key] = []; wanted.push(key); }
        groups[key].push(m.id);
      }
    }

    var card = null;
    var comments = [];
    var commentsTotal = null;
    if (input.task_id !== undefined) {
      var t = first[2];
      if (!isObj(t) || typeof t.title !== "string" || typeof t.status !== "string") {
        return failed("task.get: title or status is missing");
      }
      var d = cutText(t.description, perItem, budget);
      card = { task_id: input.task_id, title: t.title.slice(0, 300), status: t.status,
               description: typeof t.description === "string" ? d.text : null, description_cut: d.cut,
               execution_epoch: isInt(t.executionEpoch) ? t.executionEpoch : null };
      if (commentLimit > 0) {
        var c = first[3];
        if (!isObj(c) || !Array.isArray(c.data)) return failed("task.comments.list: unexpected shape");
        commentsTotal = isInt(c.total) ? c.total : null;
        for (var j = 0; j < c.data.length && j < commentLimit; j++) {
          var row = isObj(c.data[j]) ? c.data[j] : {};
          var cb = cutText(row.body, perItem, budget);
          comments.push({ id: str(row.id), at: str(row.createdAt), actor_type: str(row.actorType),
                          body: cb.text, body_cut: cb.cut });
        }
      }
    }

    // newest_direct: some of the shown letters may be read already, so this is the least number of unread ones not shown
    var unreadTotal = source === "unread" ? peek.remaining : counts.direct;
    var notShown = isInt(unreadTotal) ? Math.max(0, unreadTotal - letters.length) : null;
    var memo = {
      phase: "threads",
      self: str(peek.agent),
      out: {
        status: "ok", marks_read: false, agent: str(peek.agent),
        unread: { total: counts.total, direct: counts.direct,
                  broadcast: isInt(counts.broadcast) ? counts.broadcast : null,
                  mentions: isInt(counts.mentions) ? counts.mentions : null },
        letters: letters,
        letters_source: source,
        letters_not_shown: notShown,
        threads: [], threads_omitted: wanted.slice(maxThreads),
        card: card, comments: comments, comments_total: commentsTotal
      },
      wanted: wanted.slice(0, maxThreads),
      groups: groups,
      left: budget.left
    };
    if (memo.wanted.length === 0) return finish(memo.out);
    return {
      calls: memo.wanted.map(function (key) {
        return { interface: "mail.mailbox.get_thread/1", project_id: mail,
                 args: { message_id: groups[key][0] } };
      }),
      memo: memo
    };
  }

  var out = state.memo.out;
  var left = { left: state.memo.left };
  for (var k = 0; k < state.memo.wanted.length; k++) {
    var th = state.results[k];
    if (!isObj(th) || !Array.isArray(th.messages)) return failed("get_thread: unexpected shape");
    var ids = state.memo.groups[state.memo.wanted[k]];
    var all = th.messages.filter(isObj);
    markAnswered(out.letters, all, state.memo.self);
    // the unread letters themselves are already above; the newest other messages are the context
    var others = all.filter(function (x) { return ids.indexOf(x.id) === -1; });
    var tail = others.slice(Math.max(0, others.length - threadTail));
    var shown = [];
    for (var n = tail.length - 1; n >= 0; n--) {   // newest first gets the character budget first
      var tb = cutText(tail[n].body, perItem, left);
      shown.unshift({ id: tail[n].id, from: str(tail[n].from_agent),
                      in_reply_to: isInt(tail[n].in_reply_to) ? tail[n].in_reply_to : null,
                      body: tb.text, body_cut: tb.cut });
    }
    out.threads.push({ thread_id: state.memo.wanted[k], letter_ids: ids, messages: shown,
                       messages_total: all.length, messages_omitted: others.length - tail.length });
  }
  return finish(out);
}

// answered: true or false when the letter's thread was read, null when it was not.
function markAnswered(letters, messages, self) {
  if (!self) return;
  letters.forEach(function (l) {
    if (!messages.some(function (x) { return x.id === l.id; })) return;   // not this letter's thread
    l.answered = messages.some(function (x) { return x.from_agent === self && x.in_reply_to === l.id; });
  });
}

// cut is true when anything the caller might expect is shortened or left out.
function finish(out) {
  var why = [];
  var bodyCut = out.letters.some(function (l) { return l.body_cut; }) ||
    out.comments.some(function (c) { return c.body_cut; }) ||
    (out.card !== null && out.card.description_cut) ||
    out.threads.some(function (t) { return t.messages.some(function (m) { return m.body_cut; }); });
  if (bodyCut) why.push("body_text");
  if (out.letters_not_shown === null) why.push("letters_remaining_unknown");
  else if (out.letters_not_shown > 0) why.push("letters");
  if (out.unread.total > out.unread.direct) why.push("non_direct_unread_not_shown");
  if (out.threads_omitted.length > 0) why.push("threads");
  if (out.threads.some(function (t) { return t.messages_omitted > 0; })) why.push("thread_messages");
  if (out.comments_total !== null && out.comments_total > out.comments.length) why.push("older_comments");
  out.cut = why.length > 0;
  out.cuts = why;
  return { result: out };
}
