"""Plain-language explanations (English + Hindi) and optional grounded LLM rewording."""
from __future__ import annotations

from . import ai

ALGO = {"md5": "MD5", "sha1": "SHA-1", "sha256": "SHA-256", None: "not stated"}


def A(a):
    return ALGO.get(a, a or "not stated")


def short(h):
    return (h[:12] + "…") if h and len(h) > 14 else (h or "—")


# Each template returns: title, explanation, fix (English) and the same in Hindi.
TEMPLATES = {
    "H1": lambda v: dict(
        title=f"Certificate hash matches no file (Exhibit {v['exhibit']})",
        explanation=f"The §63 certificate for {v['file']} gives the hash {short(v['hash'])} ({A(v['algo'])}). It does not match any file in the package under any algorithm.",
        fix="Recompute the hash of the exhibit file and correct Part B of the certificate.",
        title_hi=f"प्रमाण पत्र का हैश किसी फ़ाइल से मेल नहीं खाता (प्रदर्श {v['exhibit']})",
        explanation_hi=f"{v['file']} के §63 प्रमाण पत्र में दिया गया हैश {short(v['hash'])} पैकेज की किसी भी फ़ाइल से मेल नहीं खाता।",
        fix_hi="प्रदर्श फ़ाइल का हैश दोबारा निकालें और प्रमाण पत्र के भाग ब को सुधारें।"),
    "H2": lambda v: dict(
        title=f"Certificate for Exhibit {v['exhibit']} carries the hash of a different file",
        explanation=f"The certificate names {v['file']}, but its {A(v['algo'])} value {short(v['hash'])} is the hash of {v['other']}. The certificate therefore does not certify the file it names.",
        fix=f"Replace the hash in Part B with the {A(v['algo'])} of {v['file']} ({short(v['expected'])}) and have the expert re-sign.",
        title_hi=f"प्रदर्श {v['exhibit']} के प्रमाण पत्र में किसी दूसरी फ़ाइल का हैश है",
        explanation_hi=f"प्रमाण पत्र में फ़ाइल {v['file']} लिखी है, लेकिन उसका हैश {short(v['hash'])} वास्तव में {v['other']} का है। इसलिए यह प्रमाण पत्र अपनी बताई गई फ़ाइल को प्रमाणित नहीं करता।",
        fix_hi=f"भाग ब में {v['file']} का सही {A(v['algo'])} हैश ({short(v['expected'])}) लिखें और विशेषज्ञ से दोबारा हस्ताक्षर कराएँ।"),
    "H3": lambda v: dict(
        title=f"Hash algorithm label is wrong (Exhibit {v['exhibit']})",
        explanation=(f"Part B says the hash is {A(v['algo'])}, but the value {short(v['hash'])} ({len(v['hash'] or '')} characters) is the {A(v['actual'])} of {v['file']}."
                     if v.get("actual") else f"Part B gives a hash value but does not state which algorithm was used."),
        fix=(f"Correct the algorithm to {A(v['actual'])}, or better, add the SHA-256 value {short(v.get('sha256'))} as well." if v.get("actual")
             else "State the algorithm (prefer SHA-256) next to the hash value."),
        title_hi=f"हैश एल्गोरिथम का नाम गलत है (प्रदर्श {v['exhibit']})",
        explanation_hi=(f"भाग ब में एल्गोरिथम {A(v['algo'])} लिखा है, पर दिया गया मान {v['file']} का {A(v['actual'])} हैश है।"
                        if v.get("actual") else "भाग ब में हैश मान तो है, पर एल्गोरिथम का नाम नहीं लिखा है।"),
        fix_hi=(f"एल्गोरिथम को {A(v['actual'])} करें, या SHA-256 मान {short(v.get('sha256'))} भी जोड़ें।" if v.get("actual")
                else "हैश के साथ एल्गोरिथम (बेहतर है SHA-256) लिखें।")),
    "H4": lambda v: dict(
        title=f"Hash report value does not match {v['file']}",
        explanation=f"The hash report lists {A(v['algo'])} {short(v['hash'])} for {v['file']}, but the file's computed value is {short(v['expected'])}.",
        fix="Find out whether the file or the report is wrong; recompute and re-issue the hash report.",
        title_hi=f"हैश रिपोर्ट का मान {v['file']} से मेल नहीं खाता",
        explanation_hi=f"हैश रिपोर्ट में {v['file']} के लिए {short(v['hash'])} लिखा है, पर फ़ाइल का गणना किया गया हैश {short(v['expected'])} है।",
        fix_hi="जाँचें कि फ़ाइल गलत है या रिपोर्ट; हैश दोबारा निकालकर रिपोर्ट फिर से जारी करें।"),
    "I1": lambda v: dict(
        title=f"Inventory lists a file that is not in the package: {v['file']}",
        explanation=f"The seizure inventory (row {v['row']}) lists {v['file']}, but no such file was supplied. The inventory lists {v['listed']} files; the package holds {v['present']} evidence files.",
        fix="Add the missing file to the package, or record in writing why it was not produced.",
        title_hi=f"सूची में दर्ज फ़ाइल पैकेज में नहीं है: {v['file']}",
        explanation_hi=f"ज़ब्ती सूची (पंक्ति {v['row']}) में {v['file']} दर्ज है, पर यह फ़ाइल पैकेज में नहीं है। सूची में {v['listed']} फ़ाइलें हैं, पैकेज में {v['present']}।",
        fix_hi="गायब फ़ाइल पैकेज में जोड़ें, या लिखित में कारण दर्ज करें कि वह क्यों नहीं दी गई।"),
    "I2": lambda v: dict(
        title=f"File is not in the inventory: {v['file']}",
        explanation=f"{v['file']} is in the package but no inventory row describes it.",
        fix="Add an inventory entry for this file with its source device and capture time.",
        title_hi=f"फ़ाइल सूची में दर्ज नहीं है: {v['file']}",
        explanation_hi=f"{v['file']} पैकेज में है, पर ज़ब्ती सूची में इसका कोई विवरण नहीं है।",
        fix_hi="इस फ़ाइल के स्रोत उपकरण और समय के साथ सूची में प्रविष्टि जोड़ें।"),
    "T1": lambda v: dict(
        title=f"Converted file has no transformation record: {v['file']}",
        explanation=(f"{v['file']} is a derived copy, but no conversion record explains how it was made, so its different hash is undocumented. "
                     + (f"AI content fingerprinting suggests it was made from {v['suggested']} ({round(v['score']*100)}% similar). This is a suggestion only."
                        if v.get("suggested") else "No original with matching content was found.")),
        fix=(f"Add a transformation record ({v.get('suggested')} → {v['file']}: tool, settings, operator, time) and confirm the suggested link."
             if v.get("suggested") else "Identify the original and document the conversion."),
        title_hi=f"परिवर्तित फ़ाइल का रूपांतरण रिकॉर्ड नहीं है: {v['file']}",
        explanation_hi=(f"{v['file']} एक व्युत्पन्न प्रति है, पर इसे कैसे बनाया गया इसका कोई रिकॉर्ड नहीं है, इसलिए इसका अलग हैश अप्रलेखित है। "
                        + (f"AI सामग्री मिलान के अनुसार यह {v['suggested']} से बनी लगती है ({round(v['score']*100)}% समान)। यह केवल सुझाव है।"
                           if v.get("suggested") else "मेल खाने वाली मूल फ़ाइल नहीं मिली।")),
        fix_hi=(f"रूपांतरण रिकॉर्ड जोड़ें ({v.get('suggested')} → {v['file']}: टूल, सेटिंग, ऑपरेटर, समय) और सुझाए गए लिंक की पुष्टि करें।"
                if v.get("suggested") else "मूल फ़ाइल पहचानें और रूपांतरण का रिकॉर्ड बनाएँ।")),
    "T2": lambda v: dict(
        title=f"Documented conversion but content differs: {v['file']}",
        explanation=f"The transformation log says {v['file']} was made from {v['source']}, but their content is only {round(v['score']*100)}% similar.",
        fix="Check that the right source file was recorded in the transformation log.",
        title_hi=f"रूपांतरण दर्ज है पर सामग्री अलग है: {v['file']}",
        explanation_hi=f"लॉग के अनुसार {v['file']} को {v['source']} से बनाया गया, पर दोनों की सामग्री केवल {round(v['score']*100)}% समान है।",
        fix_hi="जाँचें कि रूपांतरण लॉग में सही स्रोत फ़ाइल दर्ज है।"),
    "T3": lambda v: dict(
        title=f"Transformation record hash does not match: {v['file']}",
        explanation=f"The transformation log gives {short(v['hash'])} for {v['file']}, but the file's SHA-256 is {short(v['expected'])}.",
        fix="Correct the transformation log or establish which copy is authoritative.",
        title_hi=f"रूपांतरण रिकॉर्ड का हैश मेल नहीं खाता: {v['file']}",
        explanation_hi=f"रूपांतरण लॉग में {v['file']} का हैश {short(v['hash'])} है, पर फ़ाइल का SHA-256 {short(v['expected'])} है।",
        fix_hi="रूपांतरण लॉग सुधारें या तय करें कि कौन सी प्रति प्रामाणिक है।"),
    "C0": lambda v: dict(
        title=f"Certificate names a file that is not in the package: {v['file']}",
        explanation=f"The §63 certificate for Exhibit {v['exhibit']} refers to {v['file']}, which was not supplied.",
        fix="Supply the file or correct the file name in the certificate.",
        title_hi=f"प्रमाण पत्र में दर्ज फ़ाइल पैकेज में नहीं है: {v['file']}",
        explanation_hi=f"प्रदर्श {v['exhibit']} का प्रमाण पत्र {v['file']} का उल्लेख करता है, जो पैकेज में नहीं है।",
        fix_hi="फ़ाइल उपलब्ध कराएँ या प्रमाण पत्र में फ़ाइल का नाम सुधारें।"),
    "C1": lambda v: dict(
        title=f"Part A is incomplete (Exhibit {v['exhibit']})",
        explanation=f"Part A of the certificate is missing: {', '.join(v['missing'])}.",
        fix="Fill in the missing Part A fields before submission.",
        title_hi=f"भाग अ अधूरा है (प्रदर्श {v['exhibit']})",
        explanation_hi=f"प्रमाण पत्र के भाग अ में ये जानकारी नहीं है: {', '.join(v['missing_hi'])}।",
        fix_hi="जमा करने से पहले भाग अ की खाली जानकारी भरें।"),
    "C2": lambda v: dict(
        title=f"Part B is incomplete (Exhibit {v['exhibit']})",
        explanation=f"Part B of the certificate is missing: {', '.join(v['missing'])}." + (f" The inventory gives the device serial as {v['serial_hint']}." if v.get("serial_hint") else ""),
        fix="Ask the expert to complete Part B" + (f" (device serial {v['serial_hint']})" if v.get("serial_hint") else "") + " and re-sign.",
        title_hi=f"भाग ब अधूरा है (प्रदर्श {v['exhibit']})",
        explanation_hi=f"प्रमाण पत्र के भाग ब में ये जानकारी नहीं है: {', '.join(v['missing_hi'])}।" + (f" सूची में उपकरण क्रमांक {v['serial_hint']} दिया है।" if v.get("serial_hint") else ""),
        fix_hi="विशेषज्ञ से भाग ब पूरा करवाकर दोबारा हस्ताक्षर कराएँ।"),
    "C3": lambda v: dict(
        title=f"Device serial does not match (Exhibit {v['exhibit']})",
        explanation=f"The certificate gives device serial {v['cert']}, but the inventory/metadata gives {v['other']}.",
        fix="Confirm the source device and correct whichever record is wrong.",
        title_hi=f"उपकरण क्रमांक मेल नहीं खाता (प्रदर्श {v['exhibit']})",
        explanation_hi=f"प्रमाण पत्र में क्रमांक {v['cert']} है, पर सूची/मेटाडेटा में {v['other']}।",
        fix_hi="स्रोत उपकरण की पुष्टि करें और गलत रिकॉर्ड सुधारें।"),
    "D1": lambda v: dict(
        title=f"Certificate is dated before the extraction (Exhibit {v['exhibit']})",
        explanation=f"The certificate is dated {v['cert_date']}, but it states the data was extracted on {v['extraction_date']}. A certificate cannot predate the extraction it certifies.",
        fix="Check the dates with the signatory and issue a corrected, correctly dated certificate.",
        title_hi=f"प्रमाण पत्र की तिथि निष्कर्षण से पहले की है (प्रदर्श {v['exhibit']})",
        explanation_hi=f"प्रमाण पत्र की तिथि {v['cert_date']} है, जबकि निष्कर्षण {v['extraction_date']} को हुआ। प्रमाण पत्र निष्कर्षण से पहले का नहीं हो सकता।",
        fix_hi="हस्ताक्षरकर्ता से तिथियों की पुष्टि करें और सही तिथि वाला प्रमाण पत्र जारी करें।"),
    "Z1": lambda v: dict(
        title=f"DVR clock is off by {v['drift_text']} ({v['file']})",
        explanation=f"AI read the on-screen clock as {v['clock']}, but the recording started at {v['ref']} according to {v['ref_source']}. The DVR clock is {v['drift_text']} {'behind' if v['drift_s'] < 0 else 'ahead'}."
                    + (f" The derived copy {v['derived']} carries the same offset." if v.get("derived") else ""),
        fix=f"Record the clock offset ({v['drift_text']}) in the case diary and the certificate, and correct all event times taken from this camera.",
        title_hi=f"DVR घड़ी {v['drift_text']} गलत है ({v['file']})",
        explanation_hi=f"AI ने स्क्रीन पर समय {v['clock']} पढ़ा, जबकि {v['ref_source_hi']} के अनुसार रिकॉर्डिंग {v['ref']} पर शुरू हुई। DVR घड़ी {v['drift_text']} {'पीछे' if v['drift_s'] < 0 else 'आगे'} है।",
        fix_hi=f"घड़ी का अंतर ({v['drift_text']}) केस डायरी और प्रमाण पत्र में दर्ज करें, और इस कैमरे से लिए गए सभी समय सुधारें।"),
    "Z2": lambda v: dict(
        title=f"UTC time entered as IST ({v['file']})",
        explanation=f"Inventory row {v['row']} gives {v['inv']} in an IST column, but the file metadata shows {v['meta_utc']} UTC = {v['meta_ist']} IST. The value looks like UTC typed as IST (5 h 30 min off).",
        fix=f"Correct the inventory time to {v['meta_ist']} IST, or label it as UTC.",
        title_hi=f"UTC समय को IST के रूप में दर्ज किया गया ({v['file']})",
        explanation_hi=f"सूची की पंक्ति {v['row']} में IST कॉलम में {v['inv']} लिखा है, पर मेटाडेटा के अनुसार समय {v['meta_ist']} IST है। यह UTC समय लगता है (5 घंटे 30 मिनट का अंतर)।",
        fix_hi=f"सूची में समय {v['meta_ist']} IST करें, या उसे UTC लिखें।"),
    "Z3": lambda v: dict(
        title=f"Timezone not stated ({v['file']})",
        explanation=f"The capture time {v['inv']} has no timezone. TraceSure keeps it as written and does not assume IST or UTC.",
        fix="State the timezone for every recorded time.",
        title_hi=f"समय क्षेत्र नहीं लिखा ({v['file']})",
        explanation_hi=f"समय {v['inv']} के साथ समय क्षेत्र नहीं लिखा है। TraceSure इसे IST या UTC नहीं मानता।",
        fix_hi="हर दर्ज समय के साथ समय क्षेत्र लिखें।"),
    "K1": lambda v: dict(
        title=f"Impossible order in the chain of custody ({v['file']})",
        explanation=f"{v['text']}. According to {v['later']} and {v['earlier'] or 'the current date'}, a later step in the "
                    "evidence's life happened before an earlier one, which cannot be true.",
        fix="Check both dates against the original seizure memo, lab register and certificate, and correct the wrong record.",
        title_hi=f"साक्ष्य की हिरासत-श्रृंखला में असंभव क्रम ({v['file']})",
        explanation_hi=f"{v['text']}। साक्ष्य के जीवन का बाद वाला चरण पहले वाले चरण से पहले दर्ज है, जो संभव नहीं है।",
        fix_hi="दोनों तिथियों को मूल ज़ब्ती मेमो, लैब रजिस्टर और प्रमाण पत्र से मिलाएँ और गलत रिकॉर्ड सुधारें।"),
    "B1": lambda v: dict(
        title=f"Bank balance does not carry forward at row {v['row']} ({v['doc']})",
        explanation=f"Row {v['prev_row']}'s balance plus this row's credit minus its debit gives Rs {v['expected']:,.2f}, but the "
                    f"statement prints Rs {v['printed']:,.2f} on {v['date']} (difference Rs {v['difference']:,.2f}). A row may have "
                    "been removed, added or edited between rows, or the export is incomplete.",
        fix="Obtain the statement for this period directly from the bank (certified copy under the Bankers' Books Evidence Act) "
            "and compare these rows.",
        title_hi=f"बैंक शेष पंक्ति {v['row']} पर आगे नहीं जुड़ता ({v['doc']})",
        explanation_hi=f"पिछली पंक्ति के शेष में जमा जोड़ने और निकासी घटाने पर Rs {v['expected']:,.2f} आता है, पर विवरण में "
                       f"{v['date']} को Rs {v['printed']:,.2f} छपा है (अंतर Rs {v['difference']:,.2f})। कोई पंक्ति हटाई, जोड़ी या बदली गई हो सकती है।",
        fix_hi="इस अवधि का विवरण सीधे बैंक से (बैंकर्स बुक्स एविडेंस एक्ट के तहत प्रमाणित प्रति) लें और इन पंक्तियों का मिलान करें।"),
    "B2": lambda v: dict(
        title=f"Bank statement rows out of order or duplicated ({v['doc']})",
        explanation=f"{v['order']} row(s) are dated earlier than the row above them and {v['dups']} row(s) are exact duplicates "
                    f"(rows {', '.join(map(str, v['rows']))}). Bank exports are normally in strict date order without repeats.",
        fix="Compare these rows with a fresh export or the bank's certified copy.",
        title_hi=f"बैंक विवरण की पंक्तियाँ क्रम से बाहर या दोहराई गई ({v['doc']})",
        explanation_hi=f"{v['order']} पंक्ति(याँ) ऊपर वाली पंक्ति से पहले की तिथि की हैं और {v['dups']} पंक्ति(याँ) हूबहू दोहराई गई हैं।",
        fix_hi="इन पंक्तियों का नए निर्यात या बैंक की प्रमाणित प्रति से मिलान करें।"),
    "B3": lambda v: dict(
        title=f"{v['count']} cash deposits just under Rs 50,000 ({v['doc']})",
        explanation=f"Cash deposits between Rs 45,000 and Rs 49,999 on {v['dates']}, Rs {v['total']:,.2f} in all. Deposits kept just "
                    "below the PAN reporting limit can indicate structuring. This is a lead, not a conclusion.",
        fix="Ask the bank for the deposit slips and branch CCTV for these dates, and identify who made the deposits.",
        title_hi=f"Rs 50,000 से ठीक कम के {v['count']} नकद जमा ({v['doc']})",
        explanation_hi=f"{v['dates']} को Rs 45,000 से Rs 49,999 के नकद जमा, कुल Rs {v['total']:,.2f}। PAN सीमा से ठीक नीचे रखे जमा "
                       "संरचना (structuring) का संकेत हो सकते हैं। यह केवल सुराग है।",
        fix_hi="इन तिथियों की जमा पर्चियाँ और शाखा CCTV बैंक से माँगें और जमा करने वाले की पहचान करें।"),
    "B4": lambda v: dict(
        title=f"Rs {v['amount']:,.0f} received and sent out again within 48 hours ({v['doc']})",
        explanation=f"Rs {v['amount']:,.2f} came in on {v['date']} from {v['from']} (row {v['row']}) and Rs {v['out']:,.2f} left by "
                    f"{v['out_date']} (up to row {v['out_row']}). Money passing straight through an account is a common pattern in "
                    "mule accounts. This is a lead, not a conclusion.",
        fix="Trace the sender and the receivers through their banks and ask the account holder to explain the transfers.",
        title_hi=f"Rs {v['amount']:,.0f} आए और 48 घंटे में आगे भेज दिए गए ({v['doc']})",
        explanation_hi=f"{v['date']} को {v['from']} से Rs {v['amount']:,.2f} आए और {v['out_date']} तक Rs {v['out']:,.2f} निकल गए। "
                       "खाते से सीधे गुज़रता पैसा म्यूल खातों में आम है। यह केवल सुराग है।",
        fix_hi="भेजने और पाने वालों का उनके बैंकों से पता लगाएँ और खाताधारक से स्पष्टीकरण लें।"),
    "B5": lambda v: dict(
        title=f"Phone number {v['number']} appears in both the bank statement and the call records",
        explanation=f"{v['number']} is written in {v['count']} transaction narration(s) in {v['doc']} (rows "
                    f"{', '.join(map(str, v['rows']))}), usually as a UPI id, and the same number is in the call records.",
        fix="Get the subscriber details for this number and the UPI id's KYC from the bank or payment app.",
        title_hi=f"फ़ोन नंबर {v['number']} बैंक विवरण और कॉल रिकॉर्ड दोनों में है",
        explanation_hi=f"{v['number']} {v['doc']} के {v['count']} लेनदेन विवरण में लिखा है (अक्सर UPI id के रूप में), और यही नंबर कॉल रिकॉर्ड में भी है।",
        fix_hi="इस नंबर के ग्राहक विवरण और UPI id का KYC बैंक या भुगतान ऐप से प्राप्त करें।"),
    "P1": lambda v: dict(
        title=f"{v['number']} changed {v['what']} on {v['time'][:10]}",
        explanation=f"Until {v['last_before']} the number was used with IMEI {v['from_imei']} / IMSI {v['from_imsi']}; from "
                    f"{v['time']} with IMEI {v['to_imei']} / IMSI {v['to_imsi']} (CDR row {v['row']}). A new handset or SIM can be "
                    "routine, or can mark an attempt to change identity around the offence. This is a lead, not a conclusion.",
        fix="Seize or trace both handsets, ask the operator for the SIM issue record (CAF and date) and check whether the "
            "old IMEI appears with any other number.",
        title_hi=f"{v['number']} ने {v['time'][:10]} को हैंडसेट/सिम बदला",
        explanation_hi=f"{v['last_before']} तक नंबर IMEI {v['from_imei']} / IMSI {v['from_imsi']} के साथ था; {v['time']} से "
                       f"IMEI {v['to_imei']} / IMSI {v['to_imsi']} के साथ। यह सामान्य हो सकता है या पहचान बदलने का प्रयास। यह केवल सुराग है।",
        fix_hi="दोनों हैंडसेट ज़ब्त/ट्रेस करें, ऑपरेटर से सिम जारी होने का रिकॉर्ड (CAF) लें और पुराने IMEI को अन्य नंबरों के साथ जाँचें।"),
    "P2": lambda v: dict(
        title=f"{v['count']} impossible jump(s) in {v['number']}'s location",
        explanation="Consecutive records are too far apart for the time between them: " + "; ".join(
            f"{m['km']} km in {m['minutes']} min ({m['from_time']} → {m['to_time']}, about {m['speed']} km/h)" for m in v["examples"][:3])
            + ". This can mean a second device or SIM clone using the number, a wrongly located cell, or calls routed through a far network.",
        fix="Ask the operator to confirm the cell locations for these records and check for a duplicate SIM or IMEI.",
        title_hi=f"{v['number']} के स्थान में {v['count']} असंभव छलाँग",
        explanation_hi="लगातार रिकॉर्ड के बीच की दूरी उस समय में तय नहीं की जा सकती। दूसरा उपकरण/क्लोन सिम, गलत सेल स्थान या दूर का नेटवर्क कारण हो सकता है।",
        fix_hi="ऑपरेटर से इन रिकॉर्ड के सेल स्थान की पुष्टि कराएँ और डुप्लिकेट सिम या IMEI जाँचें।"),
    "P3": lambda v: dict(
        title=f"Contacts changed when {v['number']} switched handset/SIM ({v['date'][:10]})",
        explanation=(f"Stopped after the switch: {', '.join(x['number'] + ' (' + str(x['calls']) + ' calls before)' for x in v['stopped'])}. " if v["stopped"] else "")
            + (f"New after the switch: {', '.join(x['number'] + ' (' + str(x['calls']) + ')' for x in v['started'])}. " if v["started"] else "")
            + f"{v['kept']} regular contact(s) continued, so it is the same user; the changed contacts are worth identifying.",
        fix="Get subscriber details (CAF) for the stopped and new numbers and check them against the case.",
        title_hi=f"{v['number']} के हैंडसेट/सिम बदलने पर संपर्क बदले ({v['date'][:10]})",
        explanation_hi=f"बदलाव के बाद कुछ नियमित नंबर बंद हुए और कुछ नए नंबर शुरू हुए; {v['kept']} नियमित संपर्क जारी रहे।",
        fix_hi="बंद हुए और नए नंबरों के ग्राहक विवरण (CAF) लें और केस से मिलाएँ।"),
    "P4": lambda v: dict(
        title=f"Regular night-time contact with {v['contacts'][0]['number']}",
        explanation="Calls between 23:00 and 05:00: " + ", ".join(f"{x['number']} ({x['night']})" for x in v["contacts"])
            + ". Repeated late-night contact often points to a close associate.",
        fix="Identify these numbers and check the night calls against the incident dates.",
        title_hi=f"{v['contacts'][0]['number']} से नियमित रात्रि संपर्क",
        explanation_hi="रात 23:00 से 05:00 के बीच कॉल: " + ", ".join(f"{x['number']} ({x['night']})" for x in v["contacts"]) + "।",
        fix_hi="इन नंबरों की पहचान करें और रात्रि कॉल को घटना की तिथियों से मिलाएँ।"),
    "P5": lambda v: dict(
        title=f"{len(v['contacts'])} short-lived contact(s) with many calls",
        explanation="Numbers with 10 or more calls, all within 3 days and never again: " + "; ".join(
            f"{x['number']}: {x['calls']} calls {x['from']} – {x['to']}" for x in v["contacts"][:5])
            + ". Numbers used briefly and dropped are typical around a planned event.",
        fix="Check these dates against the incident and identify the numbers.",
        title_hi=f"कम समय के {len(v['contacts'])} संपर्क, बहुत कॉल के साथ",
        explanation_hi="ऐसे नंबर जिनसे 3 दिन के भीतर 10+ कॉल हुईं और फिर कभी नहीं: " + "; ".join(f"{x['number']} ({x['calls']})" for x in v["contacts"][:5]) + "।",
        fix_hi="इन तिथियों को घटना से मिलाएँ और नंबरों की पहचान करें।"),
    "P6": lambda v: dict(
        title=f"{v['number']} spent {v['days']} day(s) about {v['km']} km from its usual area",
        explanation=f"Usual area around {v['home']}; {v['calls']} records near {v['place']} on {v['days']} day(s), "
                    f"{v['first']} – {v['last']}. Use this to place the phone on the dates that matter.",
        fix="Compare these dates with the incident and the accused's statement of whereabouts.",
        title_hi=f"{v['number']} {v['days']} दिन सामान्य क्षेत्र से लगभग {v['km']} किमी दूर रहा",
        explanation_hi=f"सामान्य क्षेत्र {v['home']}; {v['place']} के पास {v['days']} दिन, {v['first']} – {v['last']}।",
        fix_hi="इन तिथियों को घटना और आरोपी के बताए ठिकानों से मिलाएँ।"),
    "P7": lambda v: dict(
        title=f"{v['number']} silent for {v['days']} days ({v['from']} – {v['to']})",
        explanation="No calls or SMS at all in this period. The phone may have been off, out of coverage, or replaced by another number.",
        fix="Check whether another number linked to the person was active in this period.",
        title_hi=f"{v['number']} {v['days']} दिन निष्क्रिय ({v['from']} – {v['to']})",
        explanation_hi="इस अवधि में कोई कॉल या SMS नहीं। फ़ोन बंद, कवरेज से बाहर या किसी और नंबर से बदला गया हो सकता है।",
        fix_hi="जाँचें कि इस अवधि में व्यक्ति से जुड़ा कोई और नंबर सक्रिय था या नहीं।"),
}


def render(rule: str, values: dict) -> dict:
    return TEMPLATES[rule](values)


def ai_explain(finding: dict, lang: str = "en") -> str | None:
    """Grounded rewording by a local LLM: it sees only the finding and its cited values."""
    d = finding["data"]
    facts = "\n".join(f"- {r.get('label')}: {r.get('field', '')} = {r.get('value', '')}" for r in d.get("refs", []))
    prompt = (f"Finding: {d['title']}\nDetails: {d['explanation']}\nSource records:\n{facts}\n\n"
              f"Explain this to a police Investigating Officer in {'simple Hindi' if lang == 'hi' else 'simple English'} "
              "in at most 4 short sentences, then give the exact corrective step. Use only the facts above. "
              "Do not say the evidence is tampered, authentic or admissible.")
    return ai.llm(prompt, system="You are a careful digital-evidence documentation assistant. Never invent facts.")
