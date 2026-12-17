"""Local cues for owner review. They never select a winning preference."""

import re

from . import comparison
from .relations import normal

_REASONS = {
    "opposite_order": "同样的两个对象被要求按相反顺序排列，请核对先后。",
    "options": "两条要求有共同可选项，但允许的范围不同，请确认保留哪些选择。",
    "subset": "请核对第二条的适用条件是否比第一条更具体。已核对默认标记和条件原文。",
    "reference": "缺少明确指代，请写出最终选择。",
    "relative": "缺少明确的调整结果，请写出最终要求。",
    "scope": "适用范围可能重叠，请明确各自的条件。",
    "units": "计量单位不同，请确认两条限制是否同时适用。",
    "missing_unit": "其中一个数量缺少单位，请确认按什么计量。",
    "distribution": "多个对象共用数量，请确认是合计还是分别计算。",
    "mapping": "多项要求同时对应多个对象，请确认各项分别适用于谁。",
}
_SCOPE = re.compile(
    r"(?:部分|一些|某些|其他|其它|特殊|有的|有些)(?:情况|时候|场景|条件|要求|场合|人|读者)"
    r"|(?:有时(?!间)|看情况|视情况|酌情|适用时|需要时|必要时|合适时|有要求时|有例外时|有条件时)"
    r"|\b(?:sometimes|as needed|if needed|when (?:appropriate|applicable|needed))\b"
)
_REFERENCE = re.compile(
    # In 附上一个链接, 上 completes the verb. It does not refer to a previous item.
    r"(?:这|那|另|前|(?<!最)后|(?<![附加写带放配标列补])上)(?:一)?(?:个|种|项|套|版|样)|前者|后者"
    r"|(?:参考|按|根据|使用|沿用|引用)(?:原始资料|原文|原始文件|模板|课件|笔记|文章|上次的报告)(?:里|中)?的(?:判断|分析|结论|依据|建议|要求|步骤|说明|分类|定义|最后一句|第一句)"
    r"|(?:按|按照|采用|参考|根据|沿用)[^，。,.]{0,10}(?:示范|示例|例子|样例|模板|方案|要求)的(?:方法|方式|写法|做法|格式|结构|规则|风格)"
    r"|(?:第[一二三四五六七八九十0-9]+|最后一)版(?:中|里)?的?(?:提纲|大纲|模板|方案|问题|主题|内容|要求|顺序|结构|理由|标题|例子|示例|结论|建议|依据|定义|格式|配色|称呼)"
    r"|第[一二三四五六七八九十0-9]+(?:个|份|套)(?:方案|示例|模板|版本|报告|文档|案例)(?:中|里)?的"
    # A referenced document supplies an unstated parameter. This is a
    # request for clarification, never permission to fetch that document.
    r"|(?:参考|按|用|采用|沿用|依照|照|根据|保持|保留|给出|引用|以)"
    r"(?:[\u4e00-\u9fff]{0,6})?(?:资料|文档|邮件|报告|文章|课件|讲义|文献|笔记|原文|提纲|模板|方案|原稿)"
    r"(?:里|中)?的(?:标题|正文|段落|原文|示例|引用)?(?:格式|语言|称呼|配色|颜色|语气|字数|长度|依据|规则|顺序|结构|风格|用词|用法|写法|定义|要求|内容|主题)(?=写|回复|回答|解释|整理|修改|翻译|给出|列出)"
    r"|(?:前面|上面|之前|上次|开头|末尾|首段|首句|上段|上一段|前一段)(?:写|说|选|给出|列出|提到|引用|使用)的"
    r"|(?:参考|依照|依据|根据|按照|按|用|以)(?:上[一]?段|前[一]?段|原文|模板|原始资料)(?:里|中)?的(?:建议|结构|格式|语气|用词|来源|依据|分类)"
    r"|(?:清单|列表|文档|提纲)的第[一二三四五六七八九十0-9]+(?:条|项|种)$"
    r"|\b(?:use|keep) the (?:links?|examples?|order|style|format) (?:in|from) my (?:notes?|reports?|examples?|source text)\b"
    r"|(?:保留|保持|沿用)原始(?:文档|资料|文章|文件)的(?:段落|内容|标题|章节)?(?:顺序|格式|语言|字数|长度)"
    r"|(?:参考|依照|沿用|按)(?:讲义|课件|提纲|笔记|文档|模板)的(?:排版|引用|标注|写作)(?:方式|方法|样式)"
    r"|(?:第[一二三四五六七八九十0-9]+)(?:种|个|套)(?:方案|选项|方式|配色|格式|写法|风格|规则)?(?:$|[，,。.!！ ])"
    r"|第[一二三四五六七八九十0-9]+版的(?:文档|报告|讲义|文章)?(?:格式|语言|语气|规则|风格|写法|方式|配色|先后顺序|顺序|要求|标题|正文|开头|结尾|内容|结构)"
    r"|(?:用|按|采用|引用|保留)第[一二三四五六七八九十0-9]+个(?:例子|示例|案例|来源|方案|版本)(?:$|整理|撰写|修改|处理|安排|的)"
    r"|(?:用|按|采用|沿用|参考|照用|保留)(?:原文|原始文档|反馈|笔记|提纲|报告|讲义|例子|示例|模板|上一次|最后一版|第[一二三四五六七八九十0-9]+(?:版|个例子|个示例|份报告))"
    r"(?:里|中)?的(?:标题格式|引用格式|语气|用词|风格|格式|写法|配色|顺序|顺序安排|说明|第一段|最后一段|第一句|最后一句|要求)"
    r"|(?:沿用|照|按|用|选|和|跟|换回|改回|恢复到?)(?:之前|以前|上次|上回|原来|前面|后面|上面|下面)(?:的|一样|$)"
    r"|^(?:之前|以前|上次|上回|原来|前面|后面|上面|下面)的$"
    r"|(?:上次|上回|以前|原来|之前)一样|照旧|老样子|按(?:我的)?(?:老习惯|习惯|惯例)"
    r"|(?:沿用|用回|换回|改回|恢复到?)(?:旧版|原样|原版|原有格式)"
    r"|(?:按|依照|参考|根据|沿用)(?:原始|原有|上次的|之前的)(?:安排|计划|大纲|提纲|方案|模板)"
    r"|\b(?:same as (?:before|last time)|as usual|(?:first|other|previous|last|earlier) (?:one|option))\b"
    r"|\b(?:previous|earlier|old|original|usual) (?:format|layout|style|setting|version|choice|way)\b"
    r"|\b(?:first|last|other) (?:format|style|layout|theme|color|choice)\b"
    r"|\b(?:use|keep) the \w+ (?:in|from|of) the (?:last|first|previous) (?:report|example|summary|chapter|lesson|reply|response|answer|list|outline|draft)\b"
    r"|\b(?:first|last|previous|earlier|other) (?:order|example|choice|version)\b"
    r"|\b(?:my|the) default (?:[a-z]+ ){0,2}(?:order|style|language|layout|format|theme)\b"
)
_NUMBER = r"(?:半|[零一二三四五六七八九十两百千0-9]+(?:\.[0-9]+)?)"
_EN_NUMBER = r"(?:one|two|three|four|five|six|seven|eight|nine|ten|half|\d+(?:\.\d+)?)"
_COUNT = re.compile(
    rf"(?<![第零一二三四五六七八九十百千0-9]){_NUMBER}\s*(?:个|条|点|句|段|页|行|字|列|次|种)"
    rf"|\b{_EN_NUMBER} (?:(?:bullet|key) )?(?:steps?|cases?|examples?|items?|links?|references?|sources?|lines?|paragraphs?|sentences?|words?|points?|headings?|charts?|tables?|lists?)\b"
)
_EACH = re.compile(r"各|分别|每|合计|总共|共计|一共|\b(?:each|per|total|altogether)\b")
_JOINT = re.compile(r"和|与|、|中英文|\band\b")
_MULTIPLE = re.compile(
    r"\b(?:two|three|four|five|six|seven|eight|nine|ten|[2-9]) (?:lessons|sections|summaries|reports|days|chapters)\b"
    r"|^(?:把|将|给|对|针对)?[两二三四五六七八九十2-9](?:个|份|篇|组|门|项)(?=[\u4e00-\u9fff])"
)
_DEPENDENT = re.compile(
    r"(?:使用|采用|保持|查看|参考|根据|保留|沿用|依照|按照|选择|用|按|看|给出|只给|列出|写出|依据|只讲|只写|只列|引用)"
    r"[^，。,.]{1,12}(?:指定|要求|引用|提到|说明|推荐|建议|末尾|结尾|开头|里|中)的(?:完整|全部|所有)?"
    r"(?:比较|判断|查询|标题|正文|引用|原文|整理|分类|资料|翻译|检索|阅读|分析)?"
    r"(?:数据|依据|规则|格式|用词|语言|配色|颜色|风格|称呼|结论|步骤|内容|分类|结构|写法|顺序|要求|来源|说明|长度|例子|示例|示范|案例|主题|理由|链接)|"
    r"(?:用|按|采用|沿用)原文的(?:例子|示例|案例)(?:说明|解释|讲解)|"
    r"(?:文档|报告|原文)(?:中|里)?的第[一二三四五六七八九十0-9]+(?:条引用|段引文|个例子)|"
    r"(?:前面|上面|前一[行列段页]|上一[行列段页])(?:提到|提及|要求|指定|说过)的|"
    r"(?:用|按|照|采用|沿用|给出)(?:前面|上面|之前|原始)?(?:笔记|正文|文档|报告|原文|邮件|资料|课程资料)(?:中|里)?的(?:引用格式|格式|开头|结尾|顺序|称呼|编号|结果|结论)|"
    r"(?:采用|沿用|用|按)(?:标题|正文|示例|首段|结尾)的?(?:颜色|配色|字号|语言|字体|语气)$|"
    r"(?:采用|沿用|用)原文的(?:标题|小标题|术语|例子|示例|链接|案例)$|"
    r"(?:采用|保留|保持|沿用)原文(?:标题|正文|段落|首句|结尾)?的(?:语气|风格|格式|颜色|配色|长度|缩进|用词)$"
    r"|"
    r"(?:按|参考|采用|保持|用|沿用|照)[^，。,.]{0,10}"
    r"(?:原文|原始资料|示例|提纲|模板|上一|之前|上次|第.{1,3}[个种版]|标题|正文|首段|结尾|[年月周日]报|平时|讲义|课件|原来|前一|反馈)"
    r"[^，。,.]{0,8}的(?:格式|语言|配色|颜色|风格|排版|标点|字数|字号|长度|顺序|习惯|前缀|后缀|间距|缩进|分类|写法)"
    r"|\b(?:same (?:length|language|format|style) as|as (?:in|before|usual)|match the)\b"
    r"|\b(?:use|keep) the (?:theme|order|format|language|style) of the (?:first |last )?(?:example|demo|original)\b"
    r"|(?:保留|照用|沿用|保持|采用|用)(?:邮件|文章|报告|新闻|资料|文献)?原文的?(?:段落|句子|标题|章节)?(?:第[一二三四五六七八九十0-9]+[句段行]|首句|开头|结尾|顺序|语气|用词|篇幅|长度|字数|行数|语言|称呼|主题配色)$"
    r"|原文的(?:顺序|语言|格式|内容|语气|标点)(?:不要改|不变|保持不变|照旧)$"
)
_MAPPING = re.compile(
    r"(?:和|与|、)[^，。,.]{1,16}(?:给|用于|用|配|采用|对应|放在)[^，。,.]{1,16}(?:和|与|、)"
    r"|\band\b[^,.]{1,32}\b(?:for|on|to|in|with)\b[^,.]{1,32}\band\b"
)
_ASSIGNED = re.compile(r"分别|依次|对应|各自|\brespectively\b")
_BARE_AMOUNT = re.compile(
    r"[\u4e00-\u9fff]\s+[0-9]{1,3}$"
    rf"|(?:篇幅|长短|长度|缩进|留白|间距|大小|最多|最少|至少|至多|不超过|不少于)(?:改成|用|为|是|到|在|留出|保留)?\s*{_NUMBER}$"
    rf"|\b(?:length|indent|indentation|spacing|at most|at least|limit)(?: of| to| is| at)? {_EN_NUMBER}$"
    rf"|^(?:请)?(?:每天|每周|每月|每段|每页)?(?:用|给|写|讲|看|安排|整理|采用|列出|保持在)?\s*{_NUMBER}$"
    rf"|(?:保持在|控制在|限制为|总计|改为|改到|改成|最多写|至少写|安排|查阅|列出|给出|只给|只写|只用)\s*{_NUMBER}$"
    rf"|\b(?:length|indent|spacing|limit) (?:of|to) {_EN_NUMBER} (?:for|in) (?:\w+ ){{0,5}}\w+$"
    rf"|^(?:please )?(?:(?:use|give|keep|write|include) )?{_EN_NUMBER}$"
    rf"|\b(?:use|give|keep|write|include) {_EN_NUMBER} (?:for|in) (?:an?|the|my|our) (?:[a-z]+ ){{0,3}}[a-z]+$"
    rf"|(?:写|用|给|留|读|讲|列)\s*{_NUMBER}$"
    rf"|\b(?:keep|limit) [a-z ]{{1,36}} to {_EN_NUMBER}$"
    rf"|\b(?:keep|set|hold) [a-z ]{{1,36}} at {_EN_NUMBER}$"
)
_MEASURE = re.compile(
    rf"{_NUMBER}\s*(?:个|段|句|行|页|字|列|条|点|天|空格|(?:英文)?单词)"
    rf"|\b{_EN_NUMBER} (?:words?|characters?|paragraphs?|sentences?|spaces?|pages?|lines?)\b"
)
_UNSIZED = re.compile(
    r"(?:都|全部|所有|逐一).{0,14}(?:一[项个条点句段]一[行列页段]|每[项个条点句段])"
    r"|^(?:每|一)个(?:表格|图表|概念|要点|问题|例子|章节|主题|案例)(?=.{0,6}[一二三四五六七八九十0-9])"
)
_DAY = re.compile(r"(?:每|一)(?:天|日)|\b(?:daily|(?:a|per|each|every) day)\b")
_WEEK = re.compile(r"(?:每|一)周|\b(?:weekly|(?:a|per|each|every) week)\b")
_POSITION = re.compile(
    r"第[一二三四五六七八九十0-9]+(?:条|项|段|句|页)|最后一(?:条|段|句|项)|首句|末句"
    r"|\b(?:first|last) (?:paragraph|sentence|item|example|point|page)\b"
)
_ATTRIBUTES = (
    re.compile(r"表格|\btables?\b"),
    re.compile(r"加粗|\bbold\b"),
    re.compile(r"标题|\b(?:titles?|headings?)\b"),
    re.compile(r"口语|正式语气|\b(?:informal|formal|casual)\b"),
    re.compile(r"先.{1,14}(?:后|再)|\bfirst\b.*\bthen\b"),
    re.compile(
        r"中文|汉语|英文|英语|日语|法语|德语|\b(?:english|chinese|japanese|french|german)\b"
    ),
)
_RELATIVE = re.compile(
    rf"(?:再|额外)(?:附上|补充|增加|添加|加上|安排|写|给出?|列出){_NUMBER}(?:个|条|点|句|段|页|行|字|天|小时|分钟|周)|"
    rf"(?:增加|减少|(?<!添)加|减|添|精简|(?:多|少)(?:讲|给出?|列出?|写出?|放|用|看|读|说|提|展示|提供|保留|安排|查阅|引用|说明|解释)?)\s*{_NUMBER}\s*(?:个|条|点|句|段|页|行|字|列|次|种|天|小时|分钟|周)"
    r"|(?:再|更|更加)(?:长|短|简短|简洁|精简|简明|详细|具体|多|少|大|小)(?:些|一点|一些|点)?"
    r"|(?:长|短|简短|简洁|精简|简明|详细|具体|多|少)(?:些|一点|一些)"
    r"|(?:往[前后上下]挪?|前置|后置|提前|推后)(?:一点|一些|些)"
    rf"|(?<!不要)(?<!不必)(?<!不用)(?<!不)(?:再|更)(?:加|添|减|增加|减少)(?:{_NUMBER}|一些)?$"
    rf"|\b(?:{_EN_NUMBER} (?:more|less|fewer)|(?:add|remove|increase by|decrease by|reduce by) {_EN_NUMBER}|shorter|longer)\b"
    r"|\b(?:more|fewer) (?:examples|steps|cases|items|lines|paragraphs|sentences|words|points|recommendations)\b"
)
_ABSOLUTE = re.compile(
    rf"(?:开头|结尾|末尾|首段|首句|末句|每段|每页|每行)只加{_NUMBER}(?:个|条|句|段|行|列|点)|"
    rf"(?:前|后|前面|后面|开头|结尾|末尾|末端|首尾|句末|段末)(?:只|要|都)?加{_NUMBER}个?(?:标点|逗号|句号|分号|冒号|问号|感叹号)|"
    rf"(?:开头|结尾|首行|每行|[前后]面?)(?:都)?(?:只|要|需要)?加{_NUMBER}个?空格|"
    rf"(?:总共|合计|共计|一共|总数为|改为|改成|改到|减至|增至|调整为|调整到|加到|减到|最终)\s*{_NUMBER}"
    rf"|\b(?:in total|(?:total of|change to|bringing it to) {_EN_NUMBER})\b"
)
_BOUND = re.compile(
    rf"(?:最多|至多|至少|不超过|不少于|不多于|上限|下限){_NUMBER}(句|段|页|行|字)"
)
_NEGATIVE = re.compile(r"(?:不要|不必|不能|不用|避免|禁止|不)([^，,。；;]+)$")
_INDIRECT = re.compile(
    r"(?:用|按|照|跟随|沿用)[^，,。；;]{1,12}的(?:颜色|配色|语言|字号|格式|字体|风格|写法)$"
)
_POSITIONS = (
    ("开头", "结尾"),
    ("开场", "结尾"),
    ("开场", "收尾"),
    ("开篇", "末尾"),
    ("首段", "末段"),
    ("上半场", "下半场"),
    ("上午", "下午"),
)


def _separate_positions(a, b):
    # Only separate complementary positions in the same object.
    return any(
        a.endswith(start)
        and b.endswith(end)
        and a.removesuffix(start) == b.removesuffix(end)
        for pair in _POSITIONS
        for start, end in (pair, pair[::-1])
    )


def describe(code):
    return _REASONS.get(code, "")


def _depends_on_source(value):
    # A prohibition can be applied without retrieving the prohibited
    # source. An enumerated sequence already supplies its own order.
    match = _DEPENDENT.search(value)
    if not match:
        return False
    if re.match(
        r"^(?:不要|不必|不用|不允许|禁止|避免|不得|不)(?:引用|使用|参考|采用|沿用|给出|列出)",
        value,
    ):
        return False
    return not re.search(r"[\u4e00-\u9fff]+、[\u4e00-\u9fff]+的顺序", match[0])


def _standalone(value):
    if _SCOPE.search(value):
        return "scope"
    # An explicit upper bound expressed as "no second one" is not a
    # reference to a missing choice. Keep any earlier reference intact.
    if _REFERENCE.search(re.sub(r"(?:不能有|没有|不允许有)第二个$", "", value)):
        return "reference"
    # Do not interpret a bound like 至少三条 as an instruction to remove three.
    if not _ABSOLUTE.search(value) and _RELATIVE.search(
        re.sub(
            r"(?:至少|至多|最多|最少|不少|不多|[，,]不(?:给|写|列出|要)更多$)",
            "",
            value,
        )
    ):
        return "relative"
    return ""


def reason(left, right=None):
    a = normal(left["value"]).strip("。.!！ ")
    x = normal(left.get("scene") or "")
    if right is None:
        return "scope" if _SCOPE.search(x) else _standalone(a)
    y = normal(right.get("scene") or "")
    b = normal(right["value"]).strip("。.!！ ")
    if a == b:
        return ""
    ta, tb = normal(left["topic"]), normal(right["topic"])
    if ta == tb or ta in tb or tb in ta:
        if _SCOPE.search(x) or _SCOPE.search(y):
            return "scope"
        if x and y and x != y:
            return ""
        if cue := _standalone(a) or _standalone(b):
            return cue
        if x != y:
            return ""
        # A relative style can be a valid rule on its own. When compared to
        # a fixed choice the outside reference may need clarification.
        if bool(_INDIRECT.search(a)) != bool(_INDIRECT.search(b)) and (
            "只用" in a or "只用" in b or "一律" in a or "一律" in b
        ):
            return "reference"
        first, second = _BOUND.search(a), _BOUND.search(b)
        if first and second and first[1] != second[1]:
            return "units"
    # Opposite instructions for the same action on different objects could
    # overlap. Do not infer an exception, or invent a hierarchy of objects.
    if ta != tb and not (x or y) and not _separate_positions(ta, tb):
        for neg, pos in ((a, b), (b, a)):
            match = _NEGATIVE.search(neg)
            if (
                match
                and len(match[1]) >= 3
                and pos in (match[1], "要" + match[1], "只" + match[1])
            ):
                return "scope"
    return ""


_INT = (
    r"(?:[一二两三四五六七八九]?十[一二三四五六七八九]?|[一二两三四五六七八九]|\d{1,6})"
)
_LIMIT = re.compile(
    rf"(?:(至少|不超过|至多|不少于|最多|最少)(?:列出|给出|安排|写|用|看|读|阅读|给|列)?({_INT})"
    rf"|(?<![零一二三四五六七八九十百千.0-9])({_INT})(?:至|到)({_INT}))"
    r"个?(章节|例子|示例|案例|问题|图表|表格|建议|链接|方案|要点|段|行|页|条|句|字|列|点)"
)


def _limit(value):
    def quantity(token):
        if token.isdecimal():
            return int(token)
        digits = "零一二三四五六七八九"
        tens, sep, ones = token.replace("两", "二").partition("十")
        if sep:
            return digits.index(tens or "一") * 10 + digits.index(ones or "零")
        return digits.index(tens)

    match = _LIMIT.search(value)
    if not match or _LIMIT.search(value, match.end()):
        return None
    op, n, low, high, unit = match.groups()
    if not op:
        lo, hi = quantity(low), quantity(high)
        return (unit, lo, hi) if lo <= hi else None
    if op in ("至少", "不少于", "最少"):
        return unit, quantity(n), float("inf")
    return unit, 0, quantity(n)


_CHOICES = (
    ("表格", "table", "tables"),
    ("清单", "列表", "list", "lists"),
    ("图表", "chart", "charts"),
    ("中文", "汉语", "chinese"),
    ("英文", "英语", "english"),
    ("日语", "japanese"),
    ("法语", "french"),
    ("西班牙语", "spanish"),
    ("德语", "german"),
    ("黑色", "black"),
    ("白色", "white"),
    ("红色", "red"),
    ("蓝色", "blue"),
    ("绿色", "green"),
    ("一", "one", "1"),
    ("二", "两", "two", "2"),
    ("三", "three", "3"),
    ("四", "four", "4"),
    ("五", "five", "5"),
    ("六", "six", "6"),
    ("七", "seven", "7"),
    ("八", "eight", "8"),
    ("九", "nine", "9"),
    ("十", "ten", "10"),
)


def _overlapping_options(a, b):
    # Having a common choice need not mean the rules are interchangeable.
    x, y = _limit(a), _limit(b)
    if x and y and x[0] == y[0] and x != y:
        return max(x[1], y[1]) <= min(x[2], y[2])
    if not any(re.search(r"或|\bor\b", v) for v in (a, b)):
        return False
    if any(
        re.search(r"不要|不用|禁止|不能|不允许|\b(?:never|not|avoid)\b", v)
        for v in (a, b)
    ):
        return False

    def options(value):
        tokens = set(
            re.findall(
                r"[a-z]+|\d+|[一二两三四五六七八九十]+|西班牙语|中文|汉语|英语|英文|日语|法语|德语|[黑白红蓝绿]色|表格|清单|列表|图表",
                value,
            )
        )
        return {group[0] for group in _CHOICES if tokens.intersection(group)}

    left, right = options(a), options(b)
    # Also handle explicit alternatives outside the synonym dictionary.
    # Compare whole choices only if both lists use the same operation.
    choices = [
        re.fullmatch(
            r"只?(用|看|读|选|写|给|要|保留|参考)(?:读者|我)?([\u4e00-\u9fff]{1,12}?)(?:或者?([\u4e00-\u9fff]{1,12}))?",
            v,
        )
        for v in (a, b)
    ]
    if all(choices) and choices[0][1] == choices[1][1] and not (left or right):
        left, right = (
            {s.replace("的语气", "语气") for s in m.groups()[1:] if s} for m in choices
        )
    return max(len(left), len(right)) >= 2 and left != right and bool(left & right)


def _positional_scope(left, right):
    # A position and a subject may identify the very same passage.
    # Require both a shared task and an attribute before flagging even
    # a model's "independent" verdict. Never override a verified exception.
    a, b = (normal(row["value"]) for row in (left, right))
    if not any(p.search(a) and p.search(b) for p in _ATTRIBUTES):
        return False
    if bool(_POSITION.search(a)) == bool(_POSITION.search(b)):
        # Different filters on the same attribute can apply at once.
        # Require a shared topic or the same named object in the action.
        same = normal(left["topic"]) == normal(right["topic"])
        shared = comparison.qualifiers(a, products=True) & comparison.qualifiers(
            b, products=True
        )
        if not (same or shared) or a == b:
            return False
        # Source languages, unlike output preferences, can separate jobs.
        sources = [
            re.fullmatch(r"(\w+?)原文", normal(row.get("scene") or ""))
            for row in (left, right)
        ]
        if same and all(sources):
            languages = [
                comparison.qualifiers(x[1]) & comparison.LANGUAGES for x in sources
            ]
            if all(len(x) == 1 for x in languages) and languages[0] != languages[1]:
                return False
        if same and {left.get("scene"), right.get("scene")} in (
            {"国内市场", "海外市场"},
            {"国内旅行", "海外旅行"},
        ):
            return False
        scopes = (
            comparison.qualifiers(row["topic"] + " " + (row.get("scene") or ""))
            for row in (left, right)
        )
        return comparison.compare_axes(*scopes) == "overlap"
    contexts = [
        {normal(row[f]) for f in ("topic", "scene") if row.get(f)}
        for row in (left, right)
    ]
    if contexts[0] & contexts[1]:
        return True
    x, y = (" ".join(fields) for fields in contexts)
    return bool(
        comparison.qualifiers(x, products=True)
        & comparison.qualifiers(y, products=True)
        and comparison.qualifiers(x) & comparison.qualifiers(y)
    )


def _position_under_ban(left, right):
    """A whole-document ban also applies to a named part of that document."""
    if left["topic"] != right["topic"] or left.get("scene") != right.get("scene"):
        return False
    a, b = (normal(row["value"]).rstrip("。.!！ ") for row in (left, right))
    for whole, part in ((a, b), (b, a)):
        # An explicitly named subject can restrict a universal prohibition.
        # Require the same subject on the positioned requirement.
        universal = re.fullmatch(
            r"([\u4e00-\u9fff]{2,12}?)(?:一律|全部|都)(?:禁止|不得|不许|不能|不)(.+)",
            whole,
        )
        if universal and re.fullmatch(
            r"(?:把|将)?"
            + re.escape(universal[1])
            + r"的?(?:"
            + _POSITION.pattern
            + r")(?:必须|需要|要|应当)?"
            + re.escape(universal[2]),
            part,
        ):
            return True
        ban = re.fullmatch(
            r"(?:(?:回答|答复|回复|写作|翻译)时[，,]?)?(?:不要|禁止|不能|不)(.+)", whole
        )
        position = _POSITION.search(part)
        if ban and position:
            local = part[position.end() :].lstrip("，,")
            if local == ban[1]:
                return True
            # An explicit requirement to include the prohibited object
            # still contradicts a blanket ban even when the verb differs.
            prohibited = re.fullmatch(
                r"(?:使用|出现|用|带|写|加|附上|包含)(.{2,})", ban[1]
            )
            if prohibited and re.fullmatch(
                r"(?:一定要|必须|需要|要|应当)?(?:使用|出现|用|带|写|加|附上|包含)"
                + re.escape(prohibited[1]),
                local,
            ):
                return True
    return False


def _part_and_total(left, right):
    """A length for one named part cannot be compared to a joint total."""
    for whole, part in ((left, right), (right, left)):
        text = whole["value"]
        if not (_MEASURE.search(text) and _MEASURE.search(part["value"])):
            continue
        match = re.search(
            r"([\u4e00-\u9fff]{2,12})[和与、]([\u4e00-\u9fff]{2,12}?)"
            r"(?:的)?(?:总字数|总长度|总篇幅|总安排|总共|合计|一共)",
            text,
        )
        if (
            match
            and sum(
                term in part["topic"] or term in part["value"]
                for term in match.groups()
            )
            == 1
        ):
            return True
    return False


def _linked_reason(left, right):
    """Only for pairs already linked by a validated semantic suggestion."""
    a, b = (normal(x["value"]).strip("。.!！ ") for x in (left, right))
    if a == b:
        return ""
    if _overlapping_options(a, b):
        return "options"
    # A count with incompatible units gives no basis for a numeric comparison.
    # Only match a single, explicit measure on each side.
    sizes = [re.findall(rf"{_NUMBER}个?(段|页|行|句|字)", text) for text in (a, b)]
    if all(len(units) == 1 for units in sizes) and sizes[0] != sizes[1]:
        return "units"
    if (
        _COUNT.search(a)
        and _COUNT.search(b)
        and any(_DAY.search(d) and _WEEK.search(w) for d, w in ((a, b), (b, a)))
    ):
        return "units"
    # Only compare independent context dimensions on an already linked pair.
    axes = [
        comparison.qualifiers(i["topic"] + " " + (i.get("scene") or ""))
        for i in (left, right)
    ]
    # The subject of a task and its audience or language may both apply.
    # Only compare modifiers on an otherwise identical task. A frequency
    # or a changed output format is not a distinct audience.
    if left["topic"] == right["topic"] and left.get("scene") and right.get("scene"):
        for subject, other in ((left, right), (right, left)):
            x, y = subject["scene"], other["scene"]
            if (
                len(x) >= 4
                and len(y) >= 4
                and x[-2:] == y[-2:]
                and x[:-2] in {"实验", "案例", "代码", "研究", "市场", "政策", "文献"}
                and comparison.qualifiers(y[:-2])
                & (comparison.LANGUAGES | {"新人", "专业"})
            ):
                return "scope"
    if comparison.compare_axes(*axes) == "overlap" and not (
        axes[0] - axes[1] <= comparison.qualifiers(b)
        and axes[1] - axes[0] <= comparison.qualifiers(a)
    ):
        return "scope"
    if any(re.search(r"(?<!所)有[^，。；;]{1,10}时|\bwhen i\b", v) for v in (a, b)):
        return "scope"
    for item, value, other in ((left, a, b), (right, b, a)):
        if re.search(rf"{_NUMBER}个?字", value) and re.search(
            rf"{_NUMBER}个?(?:英文)?单词|\b{_EN_NUMBER} words?\b", other
        ):
            return "units"
        if _BARE_AMOUNT.search(value) and _MEASURE.search(other):
            return "missing_unit"
        # Adding a prefix can be a complete instruction. An increment
        # competing with a total for the same objects needs clarification.
        increment = re.fullmatch(
            rf"加上{_NUMBER}((?:个|条|点|句|段|页|行|字)\w*)", value
        )
        if increment and re.search(rf"{_NUMBER}{re.escape(increment[1])}", other):
            return "relative"
        if re.search(
            r"\b(?:format|style|order) of my (?:first|last|previous) \w+$", value
        ):
            return "reference"
        if cue := _standalone(value):
            return cue
        if not _ABSOLUTE.search(value) and re.search(
            rf"(?:多|少)说{_NUMBER}(?:个|句|段|条)|\b(?:more|fewer|less) (?:chapters|sections|paragraphs|links|details)\b",
            value,
        ):
            return "relative"
        if _depends_on_source(value) and not _depends_on_source(other):
            return "reference"
        if (
            _UNSIZED.search(value)
            and not _UNSIZED.search(other)
            and len(_COUNT.findall(other)) == 1
        ):
            return "distribution"
        if (
            _MAPPING.search(value)
            and not _ASSIGNED.search(value)
            and not _MAPPING.search(other)
        ):
            return "mapping"
        if re.search(r"\bmore (?:formal|friendly|concise|detailed|direct)\b", value):
            return "relative"
        if re.search(
            r"(?:减少|增加|多给|少给)(?:示范|例子|示例|案例|细节|步骤|要点)$", value
        ):
            return "relative"
        # A count of objects is not the number allocated to each object.
        body, objects = _MULTIPLE.subn("", value)
        multiple = objects or _MULTIPLE.search(normal(item.get("scene") or ""))
        amount = _COUNT.search(body)
        # A list of attributes after a count ("first two pages in red and
        # green") does not divide that count between the attributes.
        shared = amount and (
            _JOINT.search(body[: amount.start()])
            or re.search(
                r"\bfor\b[^,.]+\band\b(?! no (?:more|less)\b)", body[amount.end() :]
            )
        )
        if (
            (
                multiple
                or shared
                or _JOINT.search(item["topic"])
                or _JOINT.search(item.get("scene") or "")
                or (
                    amount
                    and re.search(
                        r"(?:说明|描述|介绍|讲解)[^，。]{1,12}[和与、]",
                        body[amount.end() :],
                    )
                )
            )
            and not _EACH.search(value)
            and not re.search(
                r"(?:都|全部|一起|[和与、][^，。]{1,12})(?:写|放|列|排|合并)(?:在|成|到)同?一[行列段页]"
                r"|(?:不|不要|禁止|不能)(?:写|放|列|排|合并)(?:在|成|到)同?一[行列段页]",
                value,
            )
            and len(_COUNT.findall(body)) == 1
            and (
                _EACH.search(other)
                or len(_COUNT.findall(other)) >= 2
                or ((multiple or shared) and _COUNT.search(other))
            )
        ):
            return "distribution"
    return ""


def _same_action(left, right):
    """The same context may be a topic or an explicit prefix of the action."""
    for positive, negative in ((left, right), (right, left)):
        action = normal(positive["value"]).rstrip("。")
        context = normal(positive["topic"])
        if normal(negative["topic"]) in action and re.fullmatch(
            r"(?:给|在|写|做)?"
            + re.escape(context)
            + r"时[，,]?(?:不|不要|不用|不必)"
            + re.escape(action),
            normal(negative["value"]).rstrip("。"),
        ):
            return True
    return False


def _explicit_order(value):
    """Only parse a complete two-object ordering, never infer a synonym."""
    value = normal(value).strip("。.!！ ")
    if re.search(r"不|别|禁|无需|避免|如果|除非|或者|可以|也许|[、与和]", value):
        return None
    verb = r"(?:写出?|给出?|列出?|说|讲|放|展示|提供|介绍|解释)?"
    noun = r"([\u4e00-\u9fff]{2,14}?)"
    if pair := re.fullmatch(
        rf"先{verb}{noun}[，,]?(?:再|然后|后|最后){verb}{noun}", value
    ):
        return pair.groups()
    if pair := re.fullmatch(
        rf"(?:把|将)?{noun}(?:放|排|列|写)?在{noun}之?(前|后)(?:面|边)?", value
    ):
        a, b, side = pair.groups()
        return (a, b) if side == "前" else (b, a)
    return None


def opposite_order(left, right):
    if left["topic"] != right["topic"] or left.get("scene") != right.get("scene"):
        return False
    order = _explicit_order(left["value"])
    return bool(
        order
        and order[0] != order[1]
        and order[::-1] == _explicit_order(right["value"])
    )


def review(items, pairs, suggestions, failed_groups):
    """Overlay only verified pairs. Nothing here is sent back to the model."""
    checked = {tuple(sorted(s["items"])): s for s in suggestions}
    for i, j in pairs:
        key = tuple(sorted((i, j)))
        if i == j or key in failed_groups:
            continue
        left, right = items[i], items[j]
        if checked.get(key, {}).get("relation") in (
            "possible_alias",
            "conflict",
        ) and opposite_order(left, right):
            checked[key] = dict(
                checked[key], relation="conflict", rule="opposite_order"
            )
            continue
        code = reason(left, right)
        if code == "scope" and not (items[i].get("scene") or items[j].get("scene")):
            advice = checked.get(key, {})
            # The general opposite-action heuristic cannot distinguish a
            # qualified topic from an overlap. Check the cited modifier.
            if advice.get("relation") == "exception":
                general, specific = (items[k]["topic"] for k in advice["items"])
                if specific.endswith(general) and specific != general:
                    code = ""
            if advice.get("relation") == "conflict" and _same_action(
                items[i], items[j]
            ):
                code = ""
        if not code and checked.get(key, {}).get("relation") != "exception":
            if (
                left["topic"] == right["topic"]
                and left.get("scene") == right.get("scene")
                and any(
                    _BARE_AMOUNT.search(normal(x["value"]).strip("。.!！ "))
                    and _MEASURE.search(normal(y["value"]))
                    for x, y in ((left, right), (right, left))
                )
            ):
                code = "missing_unit"
            elif _positional_scope(left, right) and not (
                checked.get(key, {}).get("relation") == "conflict"
                and _position_under_ban(left, right)
            ):
                code = "scope"
            elif _part_and_total(left, right):
                code = "distribution"
            elif (
                _REFERENCE.search(normal(left["value"]))
                or _REFERENCE.search(normal(right["value"]))
            ) and comparison.qualifiers(
                left["topic"] + " " + left["value"], products=True
            ) & comparison.qualifiers(
                right["topic"] + " " + right["value"], products=True
            ):
                code = "reference"
        if not code:
            a, b = normal(left["topic"]), normal(right["topic"])
            if (a in b or b in a) and _depends_on_source(
                normal(left["value"])
            ) != _depends_on_source(normal(right["value"])):
                code = "reference"
        if not code and checked.get(key, {}).get("relation") in (
            "conflict",
            "possible_alias",
        ):
            code = _linked_reason(items[i], items[j])
        if code:
            checked[key] = {
                "relation": "uncertain",
                "items": [i, j],
                "rule": code,
                "evidence": [
                    {
                        "item": k,
                        "field": "value",
                        "start": 0,
                        "end": len(items[k]["value"]),
                    }
                    for k in (i, j)
                ],
            }
    return list(checked.values())
