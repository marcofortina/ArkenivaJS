// SPDX-License-Identifier: AGPL-3.0-or-later
// Copyright (C) 2026 Marco Fortina <marco_fortina@hotmail.it>

import { dataXmlPlugin, XML_CAPABILITY } from '@arkenivajs/data-xml';
import { runPureWorker } from './pure-worker.mjs';
import { nativeXml, verifyXml, xmlSettings } from './xml-workload.mjs';
import { xmlDocumentWorkload } from './xml-document-workload.mjs';

let active;
runPureWorker({
  name: 'xml-document',
  asynchronous: true,
  iterations: 100,
  warmupIterations: 20,
  retainRawSamples: true,
  standardSamplingRatio: 0.1,
  native: nativeXml,
  async framework() {
    return { plugin: dataXmlPlugin(xmlSettings), key: XML_CAPABILITY };
  },
  verify: verifyXml,
  workload(service) {
    active = xmlDocumentWorkload(service);
    return active.workload;
  },
  complete(_service, { measure, records }) {
    return measure ? active.complete(records) : undefined;
  },
});
