<?php
/**
 * DocForge — document conversion API  (CTF training lab: "Blind OOB XXE")
 *
 * Deliberately vulnerable. Accepts an XML/SVG document and "processes" it with
 * libxml WITHOUT disabling external entities, so DTDs and external entities are
 * resolved. The response is intentionally BLIND — it returns only document
 * metadata, never the parsed content — but it does surface parser diagnostics
 * (the "warnings" array), which is the realistic verbose-error behaviour that
 * enables error-based XXE.
 *
 * Do NOT deploy on a reachable/production network.
 */

header('Content-Type: application/json');

function respond(array $data, int $code = 200): void {
    http_response_code($code);
    echo json_encode($data, JSON_UNESCAPED_SLASHES | JSON_PRETTY_PRINT);
    exit;
}

// Accept the document from a multipart upload ("document") or the raw request body.
$xml = '';
if (!empty($_FILES['document']['tmp_name']) && is_uploaded_file($_FILES['document']['tmp_name'])) {
    $xml = file_get_contents($_FILES['document']['tmp_name']);
} else {
    $xml = file_get_contents('php://input');
}

if ($xml === '' || $xml === false) {
    respond(['status' => 'error', 'message' => 'No document provided. Upload an XML or SVG file.'], 400);
}

if (strlen($xml) > 1024 * 1024) {
    respond(['status' => 'error', 'message' => 'Document too large (max 1 MB).'], 413);
}

// --- VULNERABLE PARSE -------------------------------------------------------
// LIBXML_NOENT   : substitute entities (resolves &xxe; and parameter entities)
// LIBXML_DTDLOAD : load external DTDs referenced by the document
// External entities are NOT disabled, so file:// and http:// are fetched.
libxml_use_internal_errors(true);
libxml_clear_errors();

$dom = new DOMDocument();
$loaded = @$dom->loadXML(
    $xml,
    LIBXML_NOENT | LIBXML_DTDLOAD | LIBXML_DTDATTR | LIBXML_PARSEHUGE
);

// Collect parser diagnostics — this is the error-based side channel.
$warnings = [];
foreach (libxml_get_errors() as $err) {
    $msg = trim($err->message);
    if ($msg !== '') {
        $warnings[] = $msg;
    }
}
libxml_clear_errors();

if (!$loaded || $dom->documentElement === null) {
    respond([
        'status'   => 'error',
        'message'  => 'Document could not be processed.',
        'warnings' => $warnings,
    ], 422);
}

// --- BLIND RESPONSE ---------------------------------------------------------
// We return ONLY metadata about the document. The element/entity *content* is
// never echoed back, so there is no direct reflection of injected entities.
$root     = $dom->documentElement;
$elements = $dom->getElementsByTagName('*')->length;
$format   = (strtolower($root->nodeName) === 'svg') ? 'svg' : 'xml';

respond([
    'status'   => 'processed',
    'format'   => $format,
    'root'     => $root->nodeName,
    'elements' => $elements,
    'message'  => 'Document processed successfully.',
    'warnings' => $warnings,
]);
