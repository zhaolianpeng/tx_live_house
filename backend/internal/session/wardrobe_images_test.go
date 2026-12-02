package session

import (
	"bytes"
	"encoding/json"
	"image"
	"image/color"
	"image/jpeg"
	"mime/multipart"
	"net/http"
	"net/http/httptest"
	"net/textproto"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"liveplatform/internal/shared"
)

func testJPEG(t *testing.T) []byte {
	t.Helper()
	img := image.NewRGBA(image.Rect(0, 0, 24, 24))
	for y := 0; y < 24; y++ {
		for x := 0; x < 24; x++ {
			img.Set(x, y, color.RGBA{uint8(x * 10), uint8(y * 10), 128, 255})
		}
	}
	var buf bytes.Buffer
	if err := jpeg.Encode(&buf, img, nil); err != nil {
		t.Fatal(err)
	}
	return buf.Bytes()
}

func wardrobeUploadReq(t *testing.T, path, uid, role, category, note string, data []byte, mime string) *http.Request {
	t.Helper()
	var body bytes.Buffer
	writer := multipart.NewWriter(&body)
	header := textproto.MIMEHeader{}
	header.Set("Content-Disposition", `form-data; name="file"; filename="shirt.jpg"`)
	header.Set("Content-Type", mime)
	part, err := writer.CreatePart(header)
	if err != nil {
		t.Fatal(err)
	}
	_, _ = part.Write(data)
	_ = writer.WriteField("category", category)
	_ = writer.WriteField("note", note)
	_ = writer.Close()
	r := httptest.NewRequest(http.MethodPost, path, &body)
	r.Header.Set("Content-Type", writer.FormDataContentType())
	r.Header.Set("X-Gateway", "1")
	r.Header.Set("X-User-ID", uid)
	r.Header.Set("X-User-Role", role)
	return r
}

func newWardrobeImageEnv(t *testing.T) *Service {
	t.Helper()
	t.Setenv("UPLOAD_DIR", t.TempDir())
	return New()
}

func TestWardrobeImagePendingUntilReviewed(t *testing.T) {
	s := newWardrobeImageEnv(t)
	s.sessions.Put(shared.Session{ID: "ses_w", UserID: "usr_u", ProviderUserID: "usr_p", State: "created"})
	original := testJPEG(t)
	rec := httptest.NewRecorder()
	r := wardrobeUploadReq(t, "/api/v1/sessions/ses_w/wardrobe/images", "usr_u", "user",
		"outerwear", "通勤外套", original, "image/jpeg")
	r.SetPathValue("id", "ses_w")
	s.uploadWardrobeImage(rec, r)
	if rec.Code != http.StatusCreated {
		t.Fatalf("upload = %d %s", rec.Code, rec.Body.String())
	}
	var env shared.Envelope
	_ = json.Unmarshal(rec.Body.Bytes(), &env)
	d, _ := env.Data.(map[string]any)
	im, _ := d["image"].(map[string]any)
	if im["state"] != "pending" {
		t.Fatalf("上传后必须 pending，实际 %v", im["state"])
	}
	id := im["id"].(string)

	// pending 列表不暴露 object_key，下载也被闸门挡住。
	lr := httptest.NewRecorder()
	lreq := asRole(http.MethodGet, "/api/v1/sessions/ses_w/wardrobe/images", "usr_u", "user", "")
	lreq.SetPathValue("id", "ses_w")
	s.listWardrobeImages(lr, lreq)
	if lr.Code != http.StatusOK {
		t.Fatalf("list = %d", lr.Code)
	}
	if !strings.Contains(lr.Body.String(), `"object_key":""`) {
		t.Fatalf("待审图片的存储键必须清空：%s", lr.Body.String())
	}
	dr := httptest.NewRecorder()
	dreq := asRole(http.MethodGet, "/api/v1/sessions/ses_w/wardrobe/images/"+id+"/file", "usr_u", "user", "")
	dreq.SetPathValue("id", "ses_w")
	dreq.SetPathValue("image", id)
	s.getWardrobeImageFile(dr, dreq)
	if dr.Code != http.StatusNotFound {
		t.Fatalf("待审图片下载应 404，实际 %d", dr.Code)
	}

	// 管理员审核通过后才可看；原始字节没有直接落盘（重编码剥离元数据）。
	rr := httptest.NewRecorder()
	rreq := httptest.NewRequest(http.MethodPost, "/internal/wardrobe-images/"+id+"/review",
		strings.NewReader(`{"decision":"approve","reason":"仅外穿外套","actor":"admin_1"}`))
	rreq.Header.Set("Content-Type", "application/json")
	rreq.SetPathValue("id", id)
	s.internalReviewWardrobeImage(rr, rreq)
	if rr.Code != http.StatusOK {
		t.Fatalf("review = %d %s", rr.Code, rr.Body.String())
	}
	dr = httptest.NewRecorder()
	dreq = asRole(http.MethodGet, "/api/v1/sessions/ses_w/wardrobe/images/"+id+"/file", "usr_u", "user", "")
	dreq.SetPathValue("id", "ses_w")
	dreq.SetPathValue("image", id)
	s.getWardrobeImageFile(dr, dreq)
	if dr.Code != http.StatusOK || dr.Body.Len() == 0 {
		t.Fatalf("审核通过后应可下载，实际 %d len=%d", dr.Code, dr.Body.Len())
	}
	if dr.Header().Get("Cache-Control") != "private, no-store" {
		t.Fatal("私有图片必须 no-store")
	}
	got, _ := s.wardrobeImages.Get(id)
	path := filepath.Join(os.Getenv("UPLOAD_DIR"), filepath.FromSlash(got.ObjectKey))
	stored, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	if bytes.Equal(stored, original) {
		t.Fatal("必须落重编码后的字节，不能原样保存用户文件")
	}
	if _, err := jpeg.Decode(bytes.NewReader(stored)); err != nil {
		t.Fatalf("落盘字节不是合法 JPEG：%v", err)
	}

	// 同一次审核不可重复处理。
	dup := httptest.NewRecorder()
	rreq2 := httptest.NewRequest(http.MethodPost, "/internal/wardrobe-images/"+id+"/review",
		strings.NewReader(`{"decision":"approve","reason":"again"}`))
	rreq2.Header.Set("Content-Type", "application/json")
	rreq2.SetPathValue("id", id)
	s.internalReviewWardrobeImage(dup, rreq2)
	if dup.Code != http.StatusConflict {
		t.Fatalf("重复审核应 409，实际 %d", dup.Code)
	}
}

func TestWardrobeImageGuards(t *testing.T) {
	s := newWardrobeImageEnv(t)
	s.sessions.Put(shared.Session{ID: "ses_g", UserID: "usr_u", ProviderUserID: "usr_p", State: "created"})
	original := testJPEG(t)

	for _, tc := range []struct {
		name, uid, role, category, mime string
		data                            []byte
		want                            int
	}{
		{"主播端不可上传", "usr_p", "provider", "top", "image/jpeg", original, 403},
		{"非受控类目", "usr_u", "user", "underwear", "image/jpeg", original, 400},
		{"SVG 拒绝", "usr_u", "user", "top", "image/svg+xml", []byte("<svg/>"), 400},
		{"魔数不符", "usr_u", "user", "top", "image/jpeg", []byte("not a jpeg at all"), 400},
		{"备注过内容安全", "usr_u", "user", "top", "image/jpeg", original, 400},
	} {
		note := ""
		if tc.name == "备注过内容安全" {
			note = "加微信私下聊"
		}
		rec := httptest.NewRecorder()
		r := wardrobeUploadReq(t, "/api/v1/sessions/ses_g/wardrobe/images", tc.uid, tc.role,
			tc.category, note, tc.data, tc.mime)
		r.SetPathValue("id", "ses_g")
		s.uploadWardrobeImage(rec, r)
		if rec.Code != tc.want {
			t.Errorf("%s = %d, want %d (%s)", tc.name, rec.Code, tc.want, rec.Body.String())
		}
	}
	if len(s.wardrobeImages.List()) != 0 {
		t.Fatal("被拒请求不应落库")
	}
}

func TestWardrobeImageNonParticipantCannotView(t *testing.T) {
	s := newWardrobeImageEnv(t)
	s.sessions.Put(shared.Session{ID: "ses_x", UserID: "usr_u", ProviderUserID: "usr_p", State: "created"})
	s.wardrobeImages.Put(shared.WardrobeImage{
		ID: "wim_x", SessionID: "ses_x", UserID: "usr_u", Category: "top",
		ObjectKey: "wardrobe/x.jpg", ContentType: "image/jpeg", State: "approved",
	})
	rec := httptest.NewRecorder()
	r := asRole(http.MethodGet, "/api/v1/sessions/ses_x/wardrobe/images/wim_x/file", "usr_other", "user", "")
	r.SetPathValue("id", "ses_x")
	r.SetPathValue("image", "wim_x")
	s.getWardrobeImageFile(rec, r)
	if rec.Code != http.StatusForbidden {
		t.Fatalf("非会话参与者应 403，实际 %d", rec.Code)
	}
}
