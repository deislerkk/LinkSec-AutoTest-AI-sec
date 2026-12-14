package tokenmeter

// 历史未归属（GLOSSARY · 历史未归属）：升级前的台账（没有项目维度的旧
// 记录）在装配时逐条折成一条合计。旧记录不丢合计、不进任何项目：合计
// 没有项目、没有逐条明细、不定价，也不受读模型的查询区间与项目过滤影响。
//
// 迁移逐条进行，每条折算分两步落盘：先把含该条的合计持久化成功，才发出
// 该条的删除。两步之间中断（进程退出或落盘失败）各有各的界：合计没落盘
// → 源记录还在，什么都不会丢；删除没落盘 → 合计已含该条而它还在，下次
// 启动最多把该条再计一次。任何一点中断，重折后的合计都落在「真实总量」
// 与「真实总量 + 单条最大记录」之间——不会丢一条，也不会多计一条以上。
// 代价是每条旧记录两次落盘，只发生在升级后的第一次启动，与升级前台账的
// 大小成正比——这是这条界的价格。
// 迁移不可用（负数或非整数计数）的旧记录：留日志、原样保留，下次启动
// 重试。New 不返回错误：迁移问题只留日志，不挡启动。

import "log"

// legacyMetaKey 语义上等价于参考实现的 usage_meta/legacy 键；本仓库 Store
// 接缝里 LoadLegacy/SaveLegacy 已经绑定该键，模块内不需要再持有键名。

// loadLegacy 装载持久化的历史未归属合计。记录由本模块写入；装载时仍校验
// 数字（四个计数都是非负值），损坏或被外部改坏的记录回落到零合计并留
// 日志，不让一条坏记录挡住启动。
func (s *Service) loadLegacy() {
	l, ok, err := s.st.LoadLegacy()
	if err != nil {
		log.Printf("[tokenmeter] 历史未归属合计读取失败，回落到零: %v", err)
		return
	}
	if !ok {
		return // 从未有过旧数据：合计为零
	}
	if l.Calls < 0 || l.PromptTokens < 0 || l.CompletionTokens < 0 || l.TotalTokens < 0 {
		log.Printf("[tokenmeter] 持久化的历史未归属合计数字不可用，回落到零: %+v", l)
		return
	}
	s.legacy = l
}

// migrateLegacy 把升级前的旧记录逐条折进合计并删除源记录。每条分两步，
// 缺一不可：先持久化含本条的合计——失败即停（源记录还在，什么都不会
// 丢）；合计落盘后才删除源记录——失败也停（合计已含本条而它还在，下次
// 启动最多重计这一条）。下一条记录开始之前，本条已经完整落盘，逐条的
// 界因此成立（见包内注释）。
func (s *Service) migrateLegacy() {
	rows, err := s.st.LegacySource()
	if err != nil {
		log.Printf("[tokenmeter] 旧台账读取失败，迁移推迟到下次启动: %v", err)
		return
	}
	for _, row := range rows {
		if row.Calls < 0 || row.PromptTokens < 0 || row.CompletionTokens < 0 || row.TotalTokens < 0 {
			log.Printf("[tokenmeter] 旧台账记录 %s 数字不可用（负数），保留原记录等待下次启动: %+v", row.ID, row)
			continue
		}
		calls := row.Calls
		if calls <= 0 {
			calls = 1 // 每条旧记录恰是一次成功调用，calls 缺席或为 0 都按 1 计
		}
		// 第一步：累计并持久化含本条的合计。合计没落盘绝不发出删除。
		s.legacy.Calls += calls
		s.legacy.PromptTokens += row.PromptTokens
		s.legacy.CompletionTokens += row.CompletionTokens
		s.legacy.TotalTokens += row.TotalTokens
		if err := s.st.SaveLegacy(s.legacy); err != nil {
			log.Printf("[tokenmeter] 旧台账合计落盘失败，源记录保留到下次启动: %v", err)
			return
		}
		// 第二步：合计已落盘，删除源记录。删除没落盘时合计已含本条而它
		// 还在，下次启动最多重计这一条。
		if err := s.st.DeleteLegacySourceRow(row.ID); err != nil {
			log.Printf("[tokenmeter] 旧台账记录 %s 删除失败，保留到下次启动（下次最多重计一次）: %v", row.ID, err)
			return
		}
	}
}
