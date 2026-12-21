"""Unified analysis flow, readable overview and evidence-backed technical detail."""
from __future__ import annotations
import copy
from gui.vietnamese import label as vi
import tkinter as tk
from tkinter import ttk, messagebox, simpledialog
from secure_wave.ai.prompt import build_payload, payload_hash
from secure_wave.ai.provider import ProviderSettings
from secure_wave.application.presentation import overview, rule_name, value_text, local_time
from secure_wave.domain.models import identifier
from secure_wave.normalization.evidence import BOOL_FIELDS, PROTOCOLS, make_evidence, merge, resolve_field, snapshot_for
from gui.components import Page, tree, DocumentView, Tooltip, text_dialog, detail_dialog


def overview_parts(bundle):
    o=overview(bundle)
    parts=[(o["network"],"title"),(vi(o["mode"])+"  |  "+vi(o["result"]),"risk" if o["risks"] else "heading"),
           ("Mức độ đầy đủ · "+o["completeness"],"body"),(o["partial_warning"],"review"),
           ("Điểm mạnh","heading")]
    if not o["strengths"]:parts.append(("Chưa xác nhận được tiêu chí bảo vệ nào.","muted"))
    for item in o["strengths"]:parts.extend([(item["title"],"positive"),(item["text"],"body")])
    parts.append(("Rủi ro đã phát hiện","heading"))
    if not o["risks"]:parts.append(("Chưa phát hiện rủi ro trong dữ liệu đã xét." if bundle["result"]["assessment_status"]!="Insufficient Evidence" else "Chưa đủ bằng chứng để kết luận rủi ro.","muted"))
    for item in o["risks"]:
        parts.extend([(vi(item["severity"])+" · "+item["title"],"risk"),("Ghi nhận · "+item["detected"],"body"),
            ("Ý nghĩa · "+item["why"],"body"),("Khuyến nghị · "+item["action"],"body"),(item["basis"],"muted")])
    parts.append(("Đề xuất cải thiện","heading"))
    if not o["improvements"]:parts.append(("Chưa có đề xuất tăng cường bảo mật nào khác.","muted"))
    for item in o["improvements"]:parts.extend([(item["title"],"review"),(item["text"]+" "+item["action"],"body")])
    if o["observations"]:
        parts.append(("Cấu hình cần xem lại","heading"))
        for item in o["observations"]:parts.extend([(item["title"],"review"),(item["text"]+" "+item["action"],"body")])
    parts.append(("Thông tin còn thiếu","heading"))
    parts.extend(("• "+item,"muted") for item in o["missing"])
    if not o["missing"]:parts.append(("Đủ các trường cần thiết cho những tiêu chí đã kiểm tra.","body"))
    if o["conflicts"]:parts.extend([("Thông tin mâu thuẫn","heading"),("Cần đối chiếu các nguồn · "+", ".join(o["conflicts"]),"review")])
    parts.extend([("Phân tích AI · "+o["ai_status"],"heading")])
    parts.extend((line,"body") for line in o["ai_text"])
    if not o["ai_text"]:parts.append(("Đã có kết quả theo quy tắc. Bạn có thể chạy lại AI mà không cần quét lại.","muted"))
    parts.append(("Việc nên làm","heading"))
    parts.extend((str(i)+". "+item,"body") for i,item in enumerate(o["actions"],1))
    if not o["actions"]:parts.append(("Duy trì cập nhật thiết bị và kiểm tra các mục ngoài phạm vi đánh giá.","body"))
    parts.append(("Giới hạn đánh giá","heading"));parts.extend((item,"muted") for item in o["limitations"])
    return parts


class AssessmentPage(Page):
    def __init__(self,parent,app):
        super().__init__(parent,app,"Đánh giá theo cấu hình đã biết")
        self.analyze_button=self.button("Phân tích mạng",self.analyze)
        self.button("Nhập tay",self.manual)
        self.button("Bằng chứng",self.evidence);self.button("Thử lại AI",self.retry_ai)
        self.button("Tạo hồ sơ",self.manual_target)
        options=ttk.Frame(self);options.pack(fill="x",padx=12,pady=7)
        ttk.Label(options,text="Chế độ").pack(side="left")
        self.mode=tk.StringVar(value="Đánh giá nhanh")
        mode=ttk.Combobox(options,textvariable=self.mode,values=["Đánh giá nhanh","Đánh giá nâng cao"],state="readonly",width=22)
        mode.pack(side="left",padx=6);mode.bind("<<ComboboxSelected>>",self.mode_changed)
        Tooltip(mode,"Chế độ nhanh kiểm tra 9 tiêu chí. Chế độ nâng cao kiểm tra 18 tiêu chí và cho phép nhập cấu hình bổ sung.")
        ttk.Label(options,text="Mục đích").pack(side="left",padx=(10,0))
        self.context=tk.StringVar(value="Chưa chọn")
        context=ttk.Combobox(options,textvariable=self.context,values=["Chưa chọn","Gia đình","Công cộng","Văn phòng nhỏ"],state="readonly",width=15)
        context.pack(side="left",padx=6);context.bind("<<ComboboxSelected>>",self.context_changed)
        Tooltip(context,"Mục đích sử dụng giúp điều chỉnh khuyến nghị và không làm giảm các rủi ro đã xác định.")
        self.include_ai=tk.BooleanVar(value=bool(app.service.repository.provider_settings()))
        ttk.Checkbutton(options,text="Phân tích bằng AI",variable=self.include_ai).pack(side="left",padx=10)
        ttk.Label(self,text="Đánh giá nhanh dùng 9 tiêu chí từ dữ liệu quét. Đánh giá nâng cao dùng 18 tiêu chí. Không nhập mật khẩu thật.",style="Hint.TLabel",wraplength=950).pack(anchor="w",padx=12,pady=4)
        self.target_label=ttk.Label(self,wraplength=950);self.target_label.pack(anchor="w",padx=12,pady=5)
        self.tabs=ttk.Notebook(self);self.tabs.pack(fill="both",expand=True,padx=12,pady=7)
        self.overview=DocumentView(self.tabs);self.tabs.add(self.overview,text="Tổng quan")
        technical=ttk.Frame(self.tabs);self.tabs.add(technical,text="Chi tiết kỹ thuật")
        self.table=tree(technical,["Mã quy tắc","Tên quy tắc","Loại nhận xét","Trạng thái","Mức độ"],[140,260,105,140,70])
        self.table.bind("<<TreeviewSelect>>",lambda e:self.rule_details())
        self.detail=DocumentView(technical,height=8);self.detail.pack(fill="both",expand=True,padx=10,pady=5)
        ttk.Label(technical,text="Đạt nghĩa là đáp ứng điều kiện đang xét. Màu xám là chưa rõ hoặc ngoài phạm vi. Không dùng một tiêu chí để kết luận toàn mạng an toàn.",style="Hint.TLabel",wraplength=920).pack(anchor="w",padx=12,pady=5)
        self.analysis_in_progress=False;self.refresh()

    def bundle(self):
        if self.app.result:return self.app.service.repository.assessment(self.app.result["assessment_id"])
        return None

    def refresh(self):
        s=self.app.snapshot;self.table.delete(*self.table.get_children())
        if not s:
            self.target_label.configure(text="Chưa chọn mạng.")
            self.overview.set([("Chọn mạng để bắt đầu","title"),("Chọn mạng trong mục Quét Wi-Fi hoặc tạo hồ sơ để nhập cấu hình đã biết.","body")]);return
        self.mode.set(("Đánh giá nâng cao" if s["assessment_mode"] == "advanced" else "Đánh giá nhanh"))
        self.context.set({"unknown":"Chưa chọn","home":"Gia đình","public":"Công cộng","small_office":"Văn phòng nhỏ"}[s["scope"]["usage_context"]])
        self.target_label.configure(text=f"Mạng · {s['target']['ssid_display'] or 'Mạng ẩn hoặc nhập tay'}   |   {s['target']['bssid'] or 'Chưa nhập BSSID'}   |   {len(s['evidence'])} mục bằng chứng")
        if self.app.result:
            bundle=self.bundle();self.overview.set(overview_parts(bundle))
            for r in self.app.result["rules"]:
                tag="risk" if r["status"]=="FAIL" else "positive" if r["status"]=="PASS" and r["finding_type"]=="requirement" else "review" if r["status"]=="PASS" else "unknown"
                self.table.insert("","end",iid=r["rule_id"],values=(r["rule_id"],rule_name(r),vi(r["finding_type"]),vi(r["status"]),vi(r["severity"] or "Chưa xếp mức")),tags=(tag,))
            self.status.set("Hoàn tất · "+vi(overview(bundle)["result"])+". Đã lưu vào Lịch sử.")
        else:
            self.overview.set([("Sẵn sàng phân tích","title"),("Chọn chế độ nhanh hoặc nâng cao rồi nhấn Phân tích mạng.","body"),
                ("Hồ sơ chưa có dữ liệu cấu hình. Chọn Nhập tay để bổ sung bằng chứng." if not s["evidence"] else "Có thể phân tích ngay. Hãy để trống thông số quản trị chưa xác định.","review"),
                ("Các quy tắc chạy trên máy. Ứng dụng sẽ hỏi trước khi gửi dữ liệu đến dịch vụ bên ngoài.","body")])
            self.status.set("Bạn có thể bổ sung dữ liệu hoặc phân tích ngay.")

    def rule_details(self):
        selected=self.table.selection()
        if not selected or not self.app.result:return
        r=next(r for r in self.app.result["rules"] if r["rule_id"]==selected[0]);s=self.app.snapshot
        parts=[(rule_name(r)+" — "+vi(r["status"]),"heading"),(r["description"],"body"),
               ("Khuyến nghị · "+r["recommendation"],"body"),("Bằng chứng đã dùng","heading")]
        used=[e for e in s["evidence"] if e["evidence_id"] in r["evidence_ids"]]
        parts.extend((f"{e['evidence_id']} — {vi(e['field_name'])}: {value_text(e['normalized_value'])}; {e['source_tool']}; {e['information_basis']}/{e['verification_status']}; {local_time(e['observed_at'])}","body") for e in used)
        if not used:parts.append(("Chưa có bằng chứng phù hợp. Xem giải thích và các trường còn thiếu.","muted"))
        parts.extend([("Còn thiếu · "+", ".join(vi(f) for f in r["missing_fields"]),"muted"),("Mâu thuẫn · "+", ".join(vi(f) for f in r["conflicting_fields"]),"review"),
                      ("Tham khảo · "+", ".join(r["reference_ids"]),"body")]);self.detail.set(parts)

    def mode_changed(self,event=None):
        s=self.app.snapshot
        if not s or not self.editable():self.refresh();return
        mode="advanced" if self.mode.get() == "Đánh giá nâng cao" else "quick"
        if mode=="quick" and any(e["source_type"]!="automatically_observed" for e in s["evidence"]):
            if not messagebox.askyesno("Phạm vi đánh giá nhanh","Bỏ dữ liệu bổ sung khỏi lần đánh giá nhanh này? Lịch sử đã lưu vẫn được giữ nguyên.",parent=self):self.refresh();return
        s=copy.deepcopy(s);s["assessment_mode"]=mode;s["scope"]["administration"]=mode=="advanced";s["snapshot_id"]=identifier("snapshot")
        if mode=="quick":s["evidence"]=[e for e in s["evidence"] if e["source_type"]=="automatically_observed" and e["information_basis"]=="observed"];s["field_resolutions"]=[]
        self.change_snapshot(s);self.refresh()

    def ensure_advanced(self):
        if not self.app.snapshot:messagebox.showinfo("Chọn mạng","Chọn mạng đã quét hoặc tạo hồ sơ trước.",parent=self);return False
        if self.app.snapshot["assessment_mode"]!="advanced":
            self.mode.set("Đánh giá nâng cao");self.mode_changed()
        return True

    def context_changed(self,event=None):
        if self.app.snapshot and self.editable():
            s=copy.deepcopy(self.app.snapshot);s["scope"]["usage_context"]={"Chưa chọn":"unknown","Gia đình":"home","Công cộng":"public","Văn phòng nhỏ":"small_office"}[self.context.get()];s["snapshot_id"]=identifier("snapshot");self.change_snapshot(s)
        self.refresh()

    def manual_target(self):
        if not self.editable():return
        name=simpledialog.askstring("Tạo hồ sơ","Tên mạng (không nhập mật khẩu)",parent=self)
        if name is None:return
        bssid=simpledialog.askstring("Tạo hồ sơ","BSSID nếu biết, nếu không hãy để trống",parent=self)
        from secure_wave.normalization.evidence import MAC
        if bssid and not MAC.fullmatch(bssid.upper()):messagebox.showerror("BSSID","Use AA:BB:CC:DD:EE:FF.",parent=self);return
        s=snapshot_for(mode="advanced");s["target"]["ssid_display"]=name[:256];s["target"]["bssid"]=bssid.upper() if bssid else None
        self.change_snapshot(s);self.refresh()

    def analyze(self):
        if self.analysis_in_progress or not self.app.snapshot or not self.editable():return
        self.analysis_in_progress=True;snapshot=copy.deepcopy(self.app.snapshot)
        def done(result):
            self.app.result=result;self.app.ai_analysis=None;self.refresh();self.tabs.select(self.overview)
            if self.include_ai.get():self._ai_step()
            else:self.app.service.record_ai_status(result,"skipped","Phân tích bằng AI was disabled.");self._completed()
        def failed(exc):
            self.analysis_in_progress=False;messagebox.showerror("Đánh giá thất bại",str(exc),parent=self)
        if not self.run(lambda:self.app.service.assess(snapshot,self.worker.report),done,error=failed,stage="Đang chuẩn bị dữ liệu"):self.analysis_in_progress=False

    assess=analyze  # Existing developer smoke entrypoint remains valid.

    def _completed(self):
        self.analysis_in_progress=False;self.refresh();self.tabs.select(self.overview)

    def _ai_step(self):
        config=self.app.service.repository.provider_settings()
        if not config:
            self.app.service.record_ai_status(self.app.result,"unavailable","Provider not configured; Security Rules completed.");self._completed();return
        s,r=copy.deepcopy(self.app.snapshot),copy.deepcopy(self.app.result)
        p=build_payload(s,r);settings=ProviderSettings(**config)
        self.progress.stop();self.status.set("Đang chờ xác nhận phân tích AI")
        if not self.confirm_ai_request(p,settings):
            self.app.service.record_ai_status(r,"skipped","User declined AI confirmation.");self._completed();return
        def done(analysis):self.app.ai_analysis=analysis;self._completed()
        def failed(exc):
            self.analysis_in_progress=False;self.refresh();self.tabs.select(self.overview)
            self.status.set("Chưa có kết quả AI. Đã lưu kết quả theo quy tắc. Bạn có thể thử lại AI.")
            messagebox.showwarning("AI chưa khả dụng",str(exc),parent=self)
        self.run(lambda:self.app.service.analyze_ai(s,r,payload_hash(p),self.worker.report),done,error=failed,stage="Đang phân tích bằng AI")

    def confirm_ai_request(self,p,settings):
        s=self.app.snapshot
        groups=[("Nơi nhận",[("Nhà cung cấp",settings.name),("Giao thức",settings.api_protocol),("Mô hình",settings.model),("Địa chỉ",settings.endpoint)]),
                ("Dữ liệu sẽ gửi",[("Định danh mạng","Đã loại bỏ SSID, BSSID, MAC, IP, tên máy, bản ghi gốc và ghi chú."),
                  ("Phạm vi",("Đánh giá nâng cao" if s["assessment_mode"] == "advanced" else "Đánh giá nhanh")),("Trường bằng chứng",", ".join(vi(e["field_name"]) for e in p["evidence"])),
                  ("Kết quả quy tắc",str(len(p["rules"]))+" quy tắc và nguồn tham khảo"),
                  ("Chi phí","Gửi một yêu cầu sau khi xác nhận. Có thể phát sinh chi phí. Không tự gửi lại hoặc đổi giao thức.")])]
        dialog=detail_dialog(self,"Kiểm tra yêu cầu gửi AI",groups,raw=p)
        approved=[]
        def send():approved.append(True);dialog.destroy()
        ttk.Button(dialog,text="Gửi yêu cầu phân tích",command=send).pack(side="left",padx=10,pady=8)
        dialog.transient(self.winfo_toplevel());dialog.grab_set();self.wait_window(dialog)
        return bool(approved)

    def retry_ai(self):
        if self.analysis_in_progress or not self.app.result or not self.editable():return
        self.analysis_in_progress=True;self._ai_step()

    ai=retry_ai

    def manual(self):
        if self.editable() and self.ensure_advanced():ManualDialog(self)
    def evidence(self):
        if self.app.snapshot and self.editable():EvidenceDialog(self)


GROUPS={
 "Bảo mật Wi-Fi":"protocol pairwise_ciphers group_cipher cipher_suites_complete pmf_capable pmf_required require_wpa3_only",
 "Chính sách mật khẩu":"password_type password_unique_nondefault password_min_length password_avoids_common",
 "Quản trị bộ định tuyến":"management_in_scope admin_shared_factory_credentials admin_web_enabled admin_transport",
 "Cài đặt WPS":"wps_supported wps_pin_enabled",
 "Phần mềm và cập nhật":"router_model firmware_version firmware_status_source firmware_supported security_updates_current security_update_pending",
 "Mạng khách":"guest_enabled guest_isolation", "Cô lập mạng":"client_isolation_required client_isolation_enabled",
 "Quản lý từ xa":"wan_admin_supported wan_admin_enabled wan_admin_needed wan_admin_source_restricted",
 "Xác thực doanh nghiệp":"eap_method enterprise_server_validation enterprise_trust_restricted"}
FIELD_HINTS={
 "password_min_length":"Chính sách của đồ án yêu cầu ít nhất 12 ký tự. Chỉ nhập độ dài tối thiểu, tuyệt đối không nhập mật khẩu thật.",
 "password_unique_nondefault":"Mật khẩu Wi-Fi có dành riêng cho mạng này và khác với mật khẩu mặc định hay không?",
 "password_avoids_common":"Chính sách có loại trừ từ phổ biến, mẫu dễ đoán và mật khẩu yếu đã biết không?",
 "admin_shared_factory_credentials":"Chỉ chọn Có khi thông tin xác thực mặc định dùng chung và đã công khai. Không áp dụng cho mật khẩu riêng của từng thiết bị.",
 "admin_transport":"Chọn HTTPS hoặc HTTP theo cấu hình quản trị cục bộ. Không nhập địa chỉ có thông tin đăng nhập.",
 "wps_pin_enabled":"Kiểm tra cài đặt đăng ký bằng mã PIN. Hỗ trợ nút bấm hoặc quảng bá WPS chưa chứng minh PIN đang hoạt động.",
 "cipher_suites_complete":"Chỉ chọn Có nếu danh sách chứa đầy đủ các bộ mã riêng và bộ mã nhóm đã cấu hình.",
 "guest_isolation":"Chỉ chọn Có nếu đã bật cơ chế tách mạng khách khỏi mạng nội bộ.",
 "client_isolation_required":"Môi trường này có yêu cầu tách các thiết bị chưa tin cậy không?",
 "enterprise_server_validation":"Đối chiếu cấu hình xác minh chứng thư EAP của thiết bị được phép. Không suy ra từ khung Beacon.",
 "firmware_status_source":"Dùng tài liệu hỗ trợ của nhà sản xuất hoặc cấu hình tại máy. Không nhập thông tin bí mật hoặc liên kết đăng nhập."}


class ManualDialog(tk.Toplevel):
    def __init__(self,page):
        super().__init__(page);self.page=page;self.title("Cấu hình bổ sung · Không nhập mật khẩu thật");self.geometry("900x640");self.minsize(720,480)
        ttk.Label(self,text="Chỉ điền thông số bạn biết. Có thể bỏ qua các trường chưa rõ. Dữ liệu tự khai cần được xác minh riêng.",wraplength=820).pack(padx=12,pady=10)
        notebook=ttk.Notebook(self);notebook.pack(fill="both",expand=True,padx=12,pady=5);self.values={}
        group=tk.StringVar(value=list(GROUPS)[0])
        selector=ttk.Combobox(self,textvariable=group,values=list(GROUPS),state="readonly",width=40)
        selector.pack(before=notebook,anchor="w",padx=14,pady=4)
        selector.bind("<<ComboboxSelected>>",lambda e:notebook.select(list(GROUPS).index(group.get())))
        # Fewer tabs are visible at once; Tk scrolls the tab strip without a new GUI library.
        for label,fields in GROUPS.items():
            form=ttk.Frame(notebook,padding=10);notebook.add(form,text=label)
            for row,name in enumerate(fields.split()):
                ttk.Label(form,text=vi(name),wraplength=340).grid(row=row*2,column=0,sticky="w",padx=5,pady=6)
                var=tk.StringVar(value="Chưa rõ");self.values[name]=var;choices=["Chưa rõ","Không áp dụng"]
                if name in BOOL_FIELDS:choices += ["Có","Không"]
                elif name=="protocol":choices += sorted(PROTOCOLS)
                elif name=="admin_transport":choices += ["HTTP","HTTPS","OTHER"]
                elif name=="eap_method":choices += ["EAP-TLS","PEAP","EAP-TTLS","OTHER"]
                elif name=="password_type":choices += ["passphrase","raw_psk"]
                fixed=name in BOOL_FIELDS or name in {"protocol","admin_transport","eap_method","password_type"}
                entry=ttk.Combobox(form,textvariable=var,values=choices,state="readonly" if fixed else "normal",width=36)
                entry.grid(row=row*2,column=1,sticky="ew",padx=5,pady=6)
                hint=FIELD_HINTS.get(name,"Đối chiếu với cấu hình thiết bị. Nếu chưa rõ, hãy bỏ qua. Dùng dấu chấm phẩy để phân cách các giá trị trong danh sách.")
                Tooltip(entry,hint);ttk.Label(form,text=hint,style="Hint.TLabel",wraplength=750).grid(row=row*2+1,column=0,columnspan=2,sticky="w",padx=5)
            form.columnconfigure(1,weight=1)
        self.verified=tk.BooleanVar(value=False);self.notes=tk.StringVar()
        ttk.Checkbutton(self,text="Tôi đã đối chiếu các trường đã nhập với nguồn cấu hình đáng tin cậy",variable=self.verified).pack(anchor="w",padx=14,pady=4)
        ttk.Label(self,text="Nguồn hoặc ghi chú xác minh (không nhập thông tin đăng nhập)").pack(anchor="w",padx=14)
        ttk.Entry(self,textvariable=self.notes).pack(fill="x",padx=14,pady=4)
        ttk.Button(self,text="Xem trước và thêm bằng chứng",command=self.save).pack(pady=10)
    def save(self):
        if not self.page.editable():return
        try:
            s=self.page.app.snapshot;additions=[]
            for field,var in self.values.items():
                value=var.get().strip()
                if value in {"","Chưa rõ","Unknown"}:continue
                na=value in {"Không áp dụng","Not Applicable"}
                value={"Có":True,"Không":False,"Yes":True,"No":False}.get(value,value)
                additions.append(make_evidence(s["target"]["target_id"],field,None if na else value,source="manually_provided",tool="Router configuration form",basis="reported",verification="verified" if self.verified.get() else "unverified",notes=self.notes.get(),availability="not_applicable" if na else None))
            if not additions:messagebox.showinfo("Chưa có bằng chứng mới","Chưa nhập thông số cấu hình. Hãy điền các mục đã biết hoặc hủy.",parent=self);return
            preview="\n".join(vi(e["field_name"])+": "+value_text(e["normalized_value"])+" (reported, "+e["verification_status"]+")" for e in additions)
            if text_dialog(self,"Xác nhận cấu hình tự khai",preview,confirm=True):
                self.page.change_snapshot(merge(s,additions));self.page.refresh();self.destroy()
        except Exception as exc:messagebox.showerror("Cấu hình không hợp lệ",str(exc),parent=self)


class EvidenceDialog(tk.Toplevel):
    def __init__(self,page):
        super().__init__(page);self.page=page;self.title("Nguồn bằng chứng · Giữ nguyên giá trị gốc");self.geometry("1050x590")
        self.table=tree(self,["Thông số","Giá trị","Căn cứ","Xác minh","Thời gian ghi nhận","Nguồn"],selectmode="extended")
        for e in page.app.snapshot["evidence"]:self.table.insert("","end",iid=e["evidence_id"],values=(vi(e["field_name"]),value_text(e["normalized_value"]),e["information_basis"],e["verification_status"],local_time(e["observed_at"]),e["source_tool"]))
        ttk.Button(self,text="Xem chi tiết bằng chứng",command=self.details).pack(side="left",padx=12,pady=10)
        ttk.Button(self,text="Dùng giá trị đã chọn",command=self.resolve).pack(side="left",padx=8,pady=10)
    def details(self):
        ids=set(self.table.selection())
        rows=[e for e in self.page.app.snapshot["evidence"] if e["evidence_id"] in ids]
        detail_dialog(self,"Chi tiết bằng chứng",[(vi(e["field_name"]),[("Giá trị",value_text(e["normalized_value"])),("Nguồn",e["source_tool"]),("Căn cứ và xác minh",e["information_basis"]+" / "+e["verification_status"]),("Thời gian",local_time(e["observed_at"])),("Ghi chú xác minh",e["notes"] or "Chưa cung cấp")]) for e in rows],raw={"evidence":rows})
    def resolve(self):
        if not self.page.editable():return
        ids=list(self.table.selection());fields={e["field_name"] for e in self.page.app.snapshot["evidence"] if e["evidence_id"] in ids}
        if len(fields)!=1:messagebox.showinfo("Chọn một thông số","Chọn các dòng bằng chứng thống nhất về cùng một thông số.",parent=self);return
        reason=simpledialog.askstring("Lý do lựa chọn","Vì sao dùng nguồn này? Các bằng chứng khác vẫn được giữ lại.",parent=self)
        if reason:
            try:self.page.change_snapshot(resolve_field(self.page.app.snapshot,fields.pop(),ids,reason));self.page.refresh();self.destroy()
            except Exception as exc:messagebox.showerror("Không thể xử lý mâu thuẫn",str(exc),parent=self)
