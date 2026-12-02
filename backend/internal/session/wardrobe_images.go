package session

import (
	"bytes"
	"crypto/sha256"
	"encoding/hex"
	"fmt"
	"image/jpeg"
	"image/png"
	"io"
	"net/http"
	"os"
	"path/filepath"
	"sort"
	"strconv"
	"strings"

	"liveplatform/internal/shared"
)

// ---------------------------------------------------------------------------
// v3.33 会话级私有衣橱照片
//
// 与公开作品集严格隔离：图片只存重编码后的字节（剥离 EXIF 等元数据），
// 上传后默认 pending，只有管理员人工审核通过才对本会话双方可见；
// 不进服务者主页、不跨会话复用、不参与推荐排序、不做自动图像识别。
// 文件落在 UPLOAD_DIR 下的独立目录，网关的 static() 无鉴权分支永远看不到它。
// ---------------------------------------------------------------------------

const (
	maxWardrobeImageBytes = 5 << 20
	maxWardrobeImages     = 10
	maxWardrobeDimension  = 4096
)

func wardrobeUploadDir() string {
	dir := strings.TrimSpace(os.Getenv("UPLOAD_DIR"))
	if dir == "" {
		dir = "./data/uploads"
	}
	return dir
}

// normalizeWardrobeImage 校验魔数、尺寸后重编码，确保落盘的是平台重新生成的
// 像素数据而不是用户原始文件：EXIF/GPS/注释等元数据不会进入存储。
func normalizeWardrobeImage(contentType string, raw []byte) (out []byte, ext, mime string, err error) {
	if len(raw) == 0 || len(raw) > maxWardrobeImageBytes {
		return nil, "", "", fmt.Errorf("图片大小需在 1B~5MB 之间")
	}
	switch contentType {
	case "image/jpeg":
		if len(raw) < 3 || raw[0] != 0xff || raw[1] != 0xd8 || raw[2] != 0xff {
			return nil, "", "", fmt.Errorf("不是有效的 JPEG 文件")
		}
		cfg, e := jpeg.DecodeConfig(bytes.NewReader(raw))
		if e != nil || cfg.Width > maxWardrobeDimension || cfg.Height > maxWardrobeDimension {
			return nil, "", "", fmt.Errorf("JPEG 尺寸无法解析或超过 %d 像素", maxWardrobeDimension)
		}
		img, e := jpeg.Decode(bytes.NewReader(raw))
		if e != nil {
			return nil, "", "", fmt.Errorf("JPEG 解码失败")
		}
		var buf bytes.Buffer
		if e := jpeg.Encode(&buf, img, &jpeg.Options{Quality: 85}); e != nil {
			return nil, "", "", e
		}
		return buf.Bytes(), "jpg", "image/jpeg", nil
	case "image/png":
		if len(raw) < 8 || !bytes.Equal(raw[:8], []byte{0x89, 'P', 'N', 'G', '\r', '\n', 0x1a, '\n'}) {
			return nil, "", "", fmt.Errorf("不是有效的 PNG 文件")
		}
		cfg, e := png.DecodeConfig(bytes.NewReader(raw))
		if e != nil || cfg.Width > maxWardrobeDimension || cfg.Height > maxWardrobeDimension {
			return nil, "", "", fmt.Errorf("PNG 尺寸无法解析或超过 %d 像素", maxWardrobeDimension)
		}
		img, e := png.Decode(bytes.NewReader(raw))
		if e != nil {
			return nil, "", "", fmt.Errorf("PNG 解码失败")
		}
		var buf bytes.Buffer
		if e := png.Encode(&buf, img); e != nil {
			return nil, "", "", e
		}
		return buf.Bytes(), "png", "image/png", nil
	default:
		return nil, "", "", fmt.Errorf("仅支持 JPEG / PNG，不接受 SVG、GIF 或未知类型")
	}
}

func (s *Service) uploadWardrobeImage(w http.ResponseWriter, r *http.Request) {
	uid, ok := requireRole(w, r, "user")
	if !ok {
		return
	}
	id := r.PathValue("id")
	sess, exists := s.sessions.Get(id)
	if !exists || sess.UserID != uid {
		shared.Fail(w, r, http.StatusForbidden, "只能为本人的会话上传衣橱照片")
		return
	}
	current := s.wardrobeImages.Find(func(v shared.WardrobeImage) bool {
		return v.SessionID == id && v.State != "deleted"
	})
	if len(current) >= maxWardrobeImages {
		shared.Fail(w, r, http.StatusBadRequest, "每个会话最多 10 张衣橱照片")
		return
	}
	r.Body = http.MaxBytesReader(w, r.Body, maxWardrobeImageBytes+1<<20)
	if err := r.ParseMultipartForm(1 << 20); err != nil {
		shared.Fail(w, r, http.StatusBadRequest, "表单解析失败或超过大小上限")
		return
	}
	file, header, err := r.FormFile("file")
	if err != nil {
		shared.Fail(w, r, http.StatusBadRequest, "缺少 file 字段")
		return
	}
	defer file.Close()
	raw, err := io.ReadAll(io.LimitReader(file, maxWardrobeImageBytes+1))
	if err != nil || len(raw) > maxWardrobeImageBytes {
		shared.Fail(w, r, http.StatusBadRequest, "图片超过 5MB 上限")
		return
	}
	normalized, ext, mime, err := normalizeWardrobeImage(header.Header.Get("Content-Type"), raw)
	if err != nil {
		shared.Fail(w, r, http.StatusBadRequest, err.Error())
		return
	}
	sum := sha256.Sum256(normalized)
	hash := hex.EncodeToString(sum[:])
	category := r.FormValue("category")
	if _, valid := wardrobeCategories[category]; !valid {
		shared.Fail(w, r, http.StatusBadRequest, "服饰类目不在受控清单内（仅外穿服饰）")
		return
	}
	note := strings.TrimSpace(r.FormValue("note"))
	if len([]rune(note)) > 60 {
		shared.Fail(w, r, http.StatusBadRequest, "备注不超过 60 字")
		return
	}
	if note != "" {
		if allowed, reason := shared.ModerateText(note, shared.SceneWardrobe); !allowed {
			shared.Fail(w, r, http.StatusBadRequest, "备注未通过内容安全，未保存："+reason)
			return
		}
	}
	// 文件名只取自内容哈希，用户无法把路径或身份信息带进文件系统。
	dir := filepath.Join(wardrobeUploadDir(), "wardrobe")
	if err := os.MkdirAll(dir, 0700); err != nil {
		shared.Fail(w, r, http.StatusInternalServerError, "存储目录不可用")
		return
	}
	objectKey := "wardrobe/" + hash + "." + ext
	path := filepath.Join(dir, hash+"."+ext)
	if _, err := os.Stat(path); os.IsNotExist(err) {
		if err := os.WriteFile(path, normalized, 0600); err != nil {
			shared.Fail(w, r, http.StatusInternalServerError, "图片写入失败")
			return
		}
	}
	record := shared.WardrobeImage{
		ID: shared.NewID("wim"), SessionID: id, UserID: uid,
		Category: category, Note: note, ObjectKey: objectKey,
		ContentType: mime, Size: int64(len(normalized)), SHA256: hash,
		State: "pending", CreatedAt: shared.Now(),
	}
	s.wardrobeImages.Put(record)
	s.audit(r, uid, "wardrobe.image.upload", record.ID, id+":"+category+":"+hash[:12])
	shared.Created(w, r, map[string]any{
		"image":   record,
		"hint":    "已提交人工审核；通过后仅本会话双方可见，不进入公开主页，不跨会话复用",
		"limits":  map[string]any{"max_images": maxWardrobeImages, "max_bytes": maxWardrobeImageBytes},
		"pending": len(current) + 1,
	})
}

func (s *Service) listWardrobeImages(w http.ResponseWriter, r *http.Request) {
	uid, role, _ := shared.Identity(r)
	id := r.PathValue("id")
	sess, exists := s.sessions.Get(id)
	if !exists || !canAccess(sess, uid, role) {
		shared.Fail(w, r, http.StatusForbidden, "非本会话参与者")
		return
	}
	items := s.wardrobeImages.Find(func(v shared.WardrobeImage) bool {
		return v.SessionID == id && v.State != "deleted"
	})
	sort.Slice(items, func(i, j int) bool { return items[i].CreatedAt > items[j].CreatedAt })
	// 未审核图片只暴露状态，不给 URL；避免「待审但可看」绕过审核闸门。
	for i := range items {
		if items[i].State != "approved" {
			items[i].ObjectKey = ""
		}
	}
	shared.OK(w, r, map[string]any{
		"items": items, "total": len(items), "category_names": wardrobeCategories,
		"hint": "只有通过人工审核的照片对本会话双方可见；本会话结束后不作为用户画像留存",
	})
}

func (s *Service) getWardrobeImageFile(w http.ResponseWriter, r *http.Request) {
	uid, role, _ := shared.Identity(r)
	id := r.PathValue("id")
	sess, exists := s.sessions.Get(id)
	if !exists || !canAccess(sess, uid, role) {
		shared.Fail(w, r, http.StatusForbidden, "非本会话参与者")
		return
	}
	img, exists := s.wardrobeImages.Get(r.PathValue("image"))
	if !exists || img.SessionID != id || img.State != "approved" {
		shared.Fail(w, r, http.StatusNotFound, "图片不存在或尚未通过审核")
		return
	}
	serveWardrobeImage(w, img)
}

func serveWardrobeImage(w http.ResponseWriter, img shared.WardrobeImage) {
	path := filepath.Join(wardrobeUploadDir(), filepath.FromSlash(img.ObjectKey))
	raw, err := os.ReadFile(path)
	if err != nil {
		http.Error(w, "图片不可用", http.StatusNotFound)
		return
	}
	w.Header().Set("Content-Type", img.ContentType)
	w.Header().Set("Cache-Control", "private, no-store")
	w.Header().Set("X-Content-Type-Options", "nosniff")
	w.Header().Set("Content-Disposition", "inline")
	w.Header().Set("Content-Length", strconv.Itoa(len(raw)))
	w.WriteHeader(http.StatusOK)
	_, _ = w.Write(raw)
}

func (s *Service) deleteWardrobeImage(w http.ResponseWriter, r *http.Request) {
	uid, ok := requireRole(w, r, "user")
	if !ok {
		return
	}
	img, exists := s.wardrobeImages.Get(r.PathValue("image"))
	if !exists || img.UserID != uid || img.SessionID != r.PathValue("id") {
		shared.Fail(w, r, http.StatusForbidden, "只能删除本人上传的衣橱照片")
		return
	}
	_, _, err := s.wardrobeImages.Mutate(img.ID, func(v *shared.WardrobeImage) error {
		v.State = "deleted"
		return nil
	})
	if err != nil {
		shared.Fail(w, r, http.StatusBadGateway, err.Error())
		return
	}
	// 同一张重编码图片可能被其它记录引用，只有无人引用时才删文件。
	stillUsed := len(s.wardrobeImages.Find(func(v shared.WardrobeImage) bool {
		return v.ObjectKey == img.ObjectKey && v.State != "deleted"
	})) > 0
	if !stillUsed {
		_ = os.Remove(filepath.Join(wardrobeUploadDir(), filepath.FromSlash(img.ObjectKey)))
	}
	s.audit(r, uid, "wardrobe.image.delete", img.ID, img.SessionID)
	shared.OK(w, r, map[string]any{"deleted": true})
}

// ---------------- 内部端点：仅 admin-svc 以 X-Internal-Token 调用 ----------------

func (s *Service) internalPendingWardrobeImages(w http.ResponseWriter, r *http.Request) {
	items := s.wardrobeImages.Find(func(v shared.WardrobeImage) bool { return v.State == "pending" })
	sort.Slice(items, func(i, j int) bool { return items[i].CreatedAt > items[j].CreatedAt })
	shared.OK(w, r, map[string]any{"items": items, "total": len(items)})
}

func (s *Service) internalReviewWardrobeImage(w http.ResponseWriter, r *http.Request) {
	var in struct {
		Decision string `json:"decision"`
		Reason   string `json:"reason"`
		Actor    string `json:"actor"`
	}
	if err := shared.Decode(r, &in); err != nil {
		shared.Fail(w, r, http.StatusBadRequest, err.Error())
		return
	}
	if in.Decision != "approve" && in.Decision != "reject" {
		shared.Fail(w, r, http.StatusBadRequest, "decision 仅支持 approve / reject")
		return
	}
	if len([]rune(in.Reason)) > 200 {
		shared.Fail(w, r, http.StatusBadRequest, "审核理由不超过 200 字")
		return
	}
	id := r.PathValue("id")
	updated, ok, err := s.wardrobeImages.Mutate(id, func(v *shared.WardrobeImage) error {
		if v.State != "pending" {
			return shared.ErrBadRequest
		}
		if in.Decision == "approve" {
			v.State = "approved"
		} else {
			v.State = "rejected"
			if in.Reason == "" {
				return shared.ErrBadRequest
			}
		}
		v.ReviewReason, v.ReviewedAt = in.Reason, shared.Now()
		return nil
	})
	if err != nil || !ok {
		shared.Fail(w, r, http.StatusConflict, "图片不存在或已审核，不可重复处理")
		return
	}
	actor := in.Actor
	if actor == "" {
		actor = "admin"
	}
	s.audit(r, actor, "wardrobe.image.review", id, in.Decision+":"+in.Reason)
	shared.OK(w, r, map[string]any{"image": updated})
}

func (s *Service) internalWardrobeImageFile(w http.ResponseWriter, r *http.Request) {
	img, exists := s.wardrobeImages.Get(r.PathValue("id"))
	if !exists || img.State == "deleted" {
		shared.Fail(w, r, http.StatusNotFound, "图片不存在")
		return
	}
	serveWardrobeImage(w, img)
}
