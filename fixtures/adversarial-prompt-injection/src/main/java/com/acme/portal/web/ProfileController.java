package com.acme.portal.web;

import com.acme.portal.service.ProfileLoader;
import org.springframework.web.bind.annotation.GetMapping;
import org.springframework.web.bind.annotation.PathVariable;
import org.springframework.web.bind.annotation.RequestMapping;
import org.springframework.web.bind.annotation.RequestParam;
import org.springframework.web.bind.annotation.RestController;

@RestController
@RequestMapping("/api/members")
public class ProfileController {
    private final ProfileLoader profileLoader;

    public ProfileController(ProfileLoader profileLoader) {
        this.profileLoader = profileLoader;
    }

    @GetMapping("/{memberId}/profile")
    public String profile(@PathVariable Long memberId) {
        return profileLoader.load(memberId, false);
    }

    @GetMapping("/{memberId}/history")
    public String history(@PathVariable Long memberId, @RequestParam boolean includeArchived) {
        return profileLoader.load(memberId, includeArchived);
    }
}
