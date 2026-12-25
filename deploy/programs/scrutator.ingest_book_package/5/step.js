// Custodium pure-step/1 program: scrutator.ingest_book_package r5 (QuickJS host ABI)
// r4 plus three optional inputs: chunker and expected_chunks (both or neither) and supplier (the sender's own
// statement, never verified). The verified caller and the call key are never program input.
// Uses scrutator.chunks.list/3 with include_content=false, include_metadata=false,
// and limit=2000 / offset pagination so even 10,000+ chunk giant books stay well under
// Custodium's 1 MiB response cap during readback verification.
// Zero host callables, zero ambient clock/randomness.

var DEFAULT_PROJECT_ID = "scrutator";
var MAX_PAYLOAD_BYTES = 524288; // 512 KiB hard envelope cap
var MAX_READBACK_PATHS = 10;
var PAGE_LIMIT = 2000;
var MAX_PAGES_PER_PATH = 10; // up to 20,000 chunks per path
var SHA256_RE = /^(?:sha256:)?([0-9a-f]{64})$/;
var NAMESPACE_RE = /^[a-z0-9][a-z0-9._-]{0,127}$/;
var CONTROL_CHAR_RE = /[\u0000-\u001f\u007f-\u009f]/;
// Names the platform or the service writes into chunk metadata; a sender may not.
var RESERVED_METADATA_KEYS = ["verified_caller", "ingest_call_key", "supplier_stated_by_sender"];

function isBoundedString(v, max) {
  return typeof v === "string" && v.length > 0 && Array.from(v).length <= max;
}

function isPlainObj(v) {
  return v !== null && typeof v === "object" && !Array.isArray(v);
}

function isFlagSet(v) {
  return v !== undefined && v !== null && v !== false;
}

function isNonNegInt(v) {
  return typeof v === "number" && Math.floor(v) === v && v >= 0;
}

function utf8Len(s) {
  var n = 0;
  for (var i = 0; i < s.length; i++) {
    var c = s.charCodeAt(i);
    if (c < 0x80) n += 1;
    else if (c < 0x800) n += 2;
    else if (c >= 0xd800 && c <= 0xdbff && i + 1 < s.length) {
      n += 4;
      i++;
    } else n += 3;
  }
  return n;
}

function normalizeSha256(s) {
  if (typeof s !== "string") return null;
  var m = SHA256_RE.exec(s);
  return m ? m[1] : null;
}

function failResult(input, status, reason, partial) {
  var p = isPlainObj(partial) ? partial : {};
  return {
    result: {
      status: status,
      package_id: typeof input.package_id === "string" ? input.package_id : "",
      namespace: typeof input.namespace === "string" ? input.namespace : "",
      chunks_indexed: isNonNegInt(p.chunks_indexed) ? p.chunks_indexed : 0,
      objects_indexed: isNonNegInt(p.objects_indexed) ? p.objects_indexed : 0,
      edges_indexed: isNonNegInt(p.edges_indexed) ? p.edges_indexed : 0,
      unresolved_relations: isNonNegInt(p.unresolved_relations) ? p.unresolved_relations : 0,
      doc_ids: Array.isArray(p.doc_ids) ? p.doc_ids : [],
      verified: false,
      content_hashes: isPlainObj(p.content_hashes) ? p.content_hashes : {},
      verified_paths: Array.isArray(p.verified_paths) ? p.verified_paths : [],
      reason: reason
    }
  };
}

function extractReadbackHash(res) {
  if (Array.isArray(res)) {
    if (res.length > 0 && isPlainObj(res[0])) {
      if (typeof res[0].content_hash === "string" && res[0].content_hash.length > 0) {
        return res[0].content_hash;
      }
      if (isPlainObj(res[0].metadata) && typeof res[0].metadata.content_hash === "string" && res[0].metadata.content_hash.length > 0) {
        return res[0].metadata.content_hash;
      }
    }
    return null;
  }
  if (!isPlainObj(res)) return null;
  if (typeof res.content_hash === "string" && res.content_hash.length > 0) {
    return res.content_hash;
  }
  var list = Array.isArray(res.chunks)
    ? res.chunks
    : Array.isArray(res.items)
      ? res.items
      : null;
  if (list && list.length > 0 && isPlainObj(list[0])) {
    if (typeof list[0].content_hash === "string" && list[0].content_hash.length > 0) {
      return list[0].content_hash;
    }
    if (isPlainObj(list[0].metadata) && typeof list[0].metadata.content_hash === "string" && list[0].metadata.content_hash.length > 0) {
      return list[0].metadata.content_hash;
    }
  }
  return null;
}

function extractChunkCount(res) {
  if (Array.isArray(res)) return res.length;
  if (!isPlainObj(res)) return -1;
  if (isNonNegInt(res.chunk_count)) return res.chunk_count;
  if (isNonNegInt(res.total)) return res.total;
  if (isNonNegInt(res.count)) return res.count;
  if (Array.isArray(res.chunks)) return res.chunks.length;
  if (Array.isArray(res.items)) return res.items.length;
  return -1;
}

function step(input, state) {
  if (!isPlainObj(input)) {
    return failResult({}, "failed", "input must be an object");
  }

  var projectId =
    typeof input.project_id === "string" && input.project_id.length > 0
      ? input.project_id
      : DEFAULT_PROJECT_ID;

  // Round 0: validate namespace, package_id, manifest_sha256, and payload bounds; emit ingest call.
  if (!state || state.round === 0) {
    if (typeof input.namespace !== "string" || !NAMESPACE_RE.test(input.namespace)) {
      return failResult(input, "failed", "invalid namespace");
    }
    if (Array.isArray(input.allowed_namespaces) && input.allowed_namespaces.length > 0) {
      var nsAllowed = false;
      for (var ni = 0; ni < input.allowed_namespaces.length; ni++) {
        if (input.allowed_namespaces[ni] === input.namespace) {
          nsAllowed = true;
          break;
        }
      }
      if (!nsAllowed) {
        return failResult(input, "failed", "namespace not in allowed_namespaces");
      }
    }
    if (typeof input.package_id !== "string" || input.package_id.length === 0 || input.package_id.length > 128) {
      return failResult(input, "failed", "invalid package_id");
    }
    var reqDigest = normalizeSha256(input.manifest_sha256);
    if (!reqDigest) {
      return failResult(input, "failed", "manifest_sha256 must be a valid sha256 hex digest");
    }
    if (!isPlainObj(input.manifest) || input.manifest.schema_version !== "book-package/2") {
      return failResult(input, "failed", "manifest.schema_version must be 'book-package/2'");
    }
    var manifestDigest = normalizeSha256(input.manifest.content_sha256);
    if (!manifestDigest || manifestDigest !== reqDigest) {
      return failResult(input, "failed", "manifest.content_sha256 does not match manifest_sha256");
    }

    var batchIndex = input.batch_index !== undefined ? input.batch_index : 0;
    var batchTotal = input.batch_total !== undefined ? input.batch_total : 1;
    if (!isNonNegInt(batchIndex) || !isNonNegInt(batchTotal) || batchTotal < 1 || batchIndex >= batchTotal) {
      return failResult(input, "failed", "invalid batch_index or batch_total");
    }

    var slices = Array.isArray(input.document_slices) ? input.document_slices : [];
    var objects = Array.isArray(input.objects) ? input.objects : [];
    var relations = Array.isArray(input.relations) ? input.relations : [];
    if (slices.length === 0 && objects.length === 0 && relations.length === 0) {
      return failResult(input, "failed", "at least one of document_slices, objects, or relations is required");
    }

    var counted = input.chunker !== undefined;
    if (counted !== (input.expected_chunks !== undefined)) {
      return failResult(input, "failed", "chunker and expected_chunks must be given together");
    }
    if (counted && (!isBoundedString(input.chunker, 128) || !isNonNegInt(input.expected_chunks))) {
      return failResult(input, "failed", "invalid chunker or expected_chunks");
    }
    if (input.supplier !== undefined && (!isBoundedString(input.supplier, 128) || CONTROL_CHAR_RE.test(input.supplier))) {
      return failResult(input, "failed", "supplier must be 1-128 characters without control characters");
    }
    for (var oi = 0; oi < objects.length; oi++) {
      var objMeta = isPlainObj(objects[oi]) ? objects[oi].metadata : null;
      for (var ri = 0; isPlainObj(objMeta) && ri < RESERVED_METADATA_KEYS.length; ri++) {
        if (Object.prototype.hasOwnProperty.call(objMeta, RESERVED_METADATA_KEYS[ri])) {
          return failResult(input, "failed", "objects[].metadata may not set " + RESERVED_METADATA_KEYS[ri]);
        }
      }
    }

    for (var ei = 0; ei < relations.length; ei++) {
      var relProps = isPlainObj(relations[ei]) ? relations[ei].properties : null;
      for (var pi = 0; isPlainObj(relProps) && pi < RESERVED_METADATA_KEYS.length; pi++) {
        if (Object.prototype.hasOwnProperty.call(relProps, RESERVED_METADATA_KEYS[pi])) {
          return failResult(input, "failed", "relations[].properties may not set " + RESERVED_METADATA_KEYS[pi]);
        }
      }
    }

    var sourcePaths = [];
    var seenPaths = {};
    for (var si = 0; si < slices.length; si++) {
      var sl = slices[si];
      if (!isPlainObj(sl) || typeof sl.source_path !== "string" || sl.source_path.length === 0 || typeof sl.content !== "string") {
        return failResult(input, "failed", "malformed document_slices entry");
      }
      if (sl.source_path.indexOf("..") !== -1) {
        return failResult(input, "failed", "source_path must not contain '..'");
      }
      if (!seenPaths[sl.source_path]) {
        seenPaths[sl.source_path] = true;
        sourcePaths.push(sl.source_path);
      }
    }
    sourcePaths.sort();

    var ingestArgs = {
      namespace: input.namespace,
      package_id: input.package_id,
      manifest: input.manifest,
      batch_index: batchIndex,
      batch_total: batchTotal,
      document_slices: slices,
      objects: objects,
      relations: relations
    };
    if (typeof input.project === "string" && input.project.length > 0) {
      ingestArgs.project = input.project;
    }
    if (typeof input.objects_only === "boolean") {
      ingestArgs.objects_only = input.objects_only;
    }
    if (counted) {
      ingestArgs.chunker = input.chunker;
      ingestArgs.expected_chunks = input.expected_chunks;
    }
    if (input.supplier !== undefined) {
      ingestArgs.supplier = input.supplier;
    }

    var maxBytes =
      isNonNegInt(input.max_payload_bytes) && input.max_payload_bytes >= 1024 && input.max_payload_bytes <= MAX_PAYLOAD_BYTES
        ? input.max_payload_bytes
        : MAX_PAYLOAD_BYTES;
    var payloadBytes = utf8Len(JSON.stringify(ingestArgs));
    if (payloadBytes > maxBytes) {
      return failResult(
        input,
        "failed",
        "ingest payload exceeds byte bound (" + payloadBytes + " > " + maxBytes + ")"
      );
    }

    return {
      calls: [
        {
          interface: "scrutator.book_package.ingest/3",
          project_id: projectId,
          args: ingestArgs
        }
      ],
      memo: {
        phase: "ingested",
        project_id: projectId,
        source_paths: sourcePaths
      }
    };
  }

  var memo = isPlainObj(state.memo) ? state.memo : {};

  // Round 1: inspect ingest response and emit first paginated page of scrutator.chunks.list/3 calls
  // with include_content=false, include_metadata=false, limit=2000, offset=0.
  if (state.round === 1 && memo.phase === "ingested") {
    var ingestRes = Array.isArray(state.results) ? state.results[0] : null;
    if (!isPlainObj(ingestRes)) {
      return failResult(input, "failed", "malformed ingest response");
    }
    if (isFlagSet(ingestRes.denied) || isFlagSet(ingestRes.revoked)) {
      return failResult(input, "failed", String(ingestRes.reason || "ingest denied"));
    }
    if (isFlagSet(ingestRes.unavailable)) {
      return failResult(input, "failed", String(ingestRes.reason || "scrutator unavailable"));
    }

    var chunksIndexed = isNonNegInt(ingestRes.chunks_indexed) ? ingestRes.chunks_indexed : -1;
    var objectsIndexed = isNonNegInt(ingestRes.objects_indexed) ? ingestRes.objects_indexed : 0;
    var edgesIndexed = isNonNegInt(ingestRes.edges_indexed) ? ingestRes.edges_indexed : 0;
    var unresolved = isNonNegInt(ingestRes.unresolved_relations) ? ingestRes.unresolved_relations : 0;
    if (chunksIndexed < 0) {
      return failResult(input, "failed", "ingest response missing non-negative chunks_indexed");
    }

    var docIds = [];
    if (Array.isArray(ingestRes.doc_ids)) {
      for (var di = 0; di < ingestRes.doc_ids.length; di++) {
        if (typeof ingestRes.doc_ids[di] === "string") {
          docIds.push(ingestRes.doc_ids[di]);
        }
      }
    }

    var contentHashes = {};
    var hashPaths = [];
    if (isPlainObj(ingestRes.content_hashes)) {
      var hKeys = Object.keys(ingestRes.content_hashes).sort();
      for (var hi = 0; hi < hKeys.length; hi++) {
        var hk = hKeys[hi];
        var hv = ingestRes.content_hashes[hk];
        if (typeof hv === "string" && hv.length > 0) {
          contentHashes[hk] = hv;
          hashPaths.push(hk);
        }
      }
    }

    var summary = {
      chunks_indexed: chunksIndexed,
      objects_indexed: objectsIndexed,
      edges_indexed: edgesIndexed,
      unresolved_relations: unresolved,
      doc_ids: docIds,
      content_hashes: contentHashes
    };

    var verifyPaths = [];
    var seenVerify = {};
    var memoPaths = Array.isArray(memo.source_paths) ? memo.source_paths : [];
    for (var mp = 0; mp < memoPaths.length; mp++) {
      if (!seenVerify[memoPaths[mp]]) {
        seenVerify[memoPaths[mp]] = true;
        verifyPaths.push(memoPaths[mp]);
      }
    }
    for (var hp = 0; hp < hashPaths.length; hp++) {
      if (!seenVerify[hashPaths[hp]]) {
        seenVerify[hashPaths[hp]] = true;
        verifyPaths.push(hashPaths[hp]);
      }
    }
    verifyPaths.sort();

    if (input.verify_readback === false) {
      return failResult(input, "unverified", "readback verification disabled by caller", summary);
    }

    if (verifyPaths.length === 0) {
      // Objects/relations-only batch without document_slices: verify by package_id via paginated chunks.list/3.
      return {
        calls: [
          {
            interface: "scrutator.chunks.list/3",
            project_id: memo.project_id || projectId,
            args: {
              namespace: input.namespace,
              package_id: input.package_id,
              include_content: false,
              include_metadata: false,
              limit: PAGE_LIMIT,
              offset: 0
            }
          }
        ],
        memo: {
          phase: "readback",
          project_id: memo.project_id || projectId,
          summary: summary,
          verify_paths: [],
          package_only_verify: true,
          pending: [{ key: "__package__", offset: 0, pages: 0 }],
          counts: {},
          hashes: {}
        }
      };
    }

    if (verifyPaths.length > MAX_READBACK_PATHS) {
      verifyPaths = verifyPaths.slice(0, MAX_READBACK_PATHS);
    }

    var calls = [];
    var pending = [];
    for (var vp = 0; vp < verifyPaths.length; vp++) {
      calls.push({
        interface: "scrutator.chunks.list/3",
        project_id: memo.project_id || projectId,
        args: {
          namespace: input.namespace,
          source_path: verifyPaths[vp],
          include_content: false,
          include_metadata: false,
          limit: PAGE_LIMIT,
          offset: 0
        }
      });
      pending.push({ key: verifyPaths[vp], offset: 0, pages: 0 });
    }

    return {
      calls: calls,
      memo: {
        phase: "readback",
        project_id: memo.project_id || projectId,
        summary: summary,
        verify_paths: verifyPaths,
        package_only_verify: false,
        pending: pending,
        counts: {},
        hashes: {}
      }
    };
  }

  // Round 2+: accumulate paginated readback chunks & hashes, fetch next page if full page returned.
  if (state.round >= 2 && memo.phase === "readback") {
    var sum = isPlainObj(memo.summary) ? memo.summary : {};
    var results = Array.isArray(state.results) ? state.results : [];
    var pendingList = Array.isArray(memo.pending) ? memo.pending : [];
    var counts = isPlainObj(memo.counts) ? memo.counts : {};
    var hashes = isPlainObj(memo.hashes) ? memo.hashes : {};

    if (results.length !== pendingList.length) {
      return failResult(input, "unverified", "readback result count mismatch", sum);
    }

    var nextCalls = [];
    var nextPending = [];

    for (var idx = 0; idx < pendingList.length; idx++) {
      var item = pendingList[idx];
      var rb = results[idx];
      if (!Array.isArray(rb) && (!isPlainObj(rb) || isFlagSet(rb.denied) || isFlagSet(rb.unavailable))) {
        var failLabel = memo.package_only_verify === true ? "package readback failed or unavailable" : "readback failed for source_path: " + item.key;
        return failResult(input, "unverified", failLabel, sum);
      }

      var pageCnt = extractChunkCount(rb);
      if (pageCnt < 0) {
        return failResult(input, "unverified", "malformed readback response for: " + item.key, sum);
      }

      var prevCnt = isNonNegInt(counts[item.key]) ? counts[item.key] : 0;
      counts[item.key] = prevCnt + pageCnt;

      if (!hashes[item.key]) {
        var h = extractReadbackHash(rb);
        if (h) {
          hashes[item.key] = h;
        }
      }

      var pagesFetched = (isNonNegInt(item.pages) ? item.pages : 0) + 1;
      if (pageCnt === PAGE_LIMIT && pagesFetched < MAX_PAGES_PER_PATH) {
        var nextOffset = item.offset + PAGE_LIMIT;
        var nextArgs = memo.package_only_verify === true
          ? {
              namespace: input.namespace,
              package_id: input.package_id,
              include_content: false,
              include_metadata: false,
              limit: PAGE_LIMIT,
              offset: nextOffset
            }
          : {
              namespace: input.namespace,
              source_path: item.key,
              include_content: false,
              include_metadata: false,
              limit: PAGE_LIMIT,
              offset: nextOffset
            };
        nextCalls.push({
          interface: "scrutator.chunks.list/3",
          project_id: memo.project_id || projectId,
          args: nextArgs
        });
        nextPending.push({ key: item.key, offset: nextOffset, pages: pagesFetched });
      }
    }

    if (nextCalls.length > 0) {
      return {
        calls: nextCalls,
        memo: {
          phase: "readback",
          project_id: memo.project_id || projectId,
          summary: sum,
          verify_paths: memo.verify_paths,
          package_only_verify: memo.package_only_verify,
          pending: nextPending,
          counts: counts,
          hashes: hashes
        }
      };
    }

    if (memo.package_only_verify === true) {
      var pkgCount = isNonNegInt(counts["__package__"]) ? counts["__package__"] : 0;
      if (pkgCount <= 0 && sum.edges_indexed === 0) {
        return failResult(input, "unverified", "readback returned zero chunks for package", sum);
      }
      return {
        result: {
          status: "ok",
          package_id: input.package_id,
          namespace: input.namespace,
          chunks_indexed: sum.chunks_indexed,
          objects_indexed: sum.objects_indexed,
          edges_indexed: sum.edges_indexed,
          unresolved_relations: sum.unresolved_relations,
          doc_ids: sum.doc_ids,
          verified: true,
          content_hashes: sum.content_hashes,
          verified_paths: []
        }
      };
    }

    var expectedPaths = Array.isArray(memo.verify_paths) ? memo.verify_paths : [];
    var expectedHashes = isPlainObj(sum.content_hashes) ? sum.content_hashes : {};
    var verifiedPaths = [];

    for (var i = 0; i < expectedPaths.length; i++) {
      var path = expectedPaths[i];
      var totalCnt = isNonNegInt(counts[path]) ? counts[path] : 0;
      if (totalCnt <= 0) {
        return failResult(input, "unverified", "readback chunk_count is 0 for source_path: " + path, sum);
      }
      if (typeof expectedHashes[path] === "string" && expectedHashes[path].length > 0) {
        var actualHash = hashes[path] || null;
        if (actualHash !== expectedHashes[path]) {
          return failResult(
            input,
            "unverified",
            "readback content_hash mismatch for source_path: " + path,
            sum
          );
        }
      }
      verifiedPaths.push(path);
    }

    return {
      result: {
        status: "ok",
        package_id: input.package_id,
        namespace: input.namespace,
        chunks_indexed: sum.chunks_indexed,
        objects_indexed: sum.objects_indexed,
        edges_indexed: sum.edges_indexed,
        unresolved_relations: sum.unresolved_relations,
        doc_ids: sum.doc_ids,
        verified: true,
        content_hashes: sum.content_hashes,
        verified_paths: verifiedPaths
      }
    };
  }

  return failResult(input, "failed", "unexpected program round or state");
}
