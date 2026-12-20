# ProjectsController
# ------------------
# Management UI for tracked repositories (fixing RES-3): view scan history,
# severity/KEV summaries, and configure repository URL, webhook alerts &
# scheduled rescanning without touching rails console.
class ProjectsController < ApplicationController
  before_action :set_project, only: [ :show, :edit, :update ]
  before_action :require_write_access!, only: [ :edit, :update ]

  def index
    @projects = Project.includes(:scans).order(:name)
  end

  def show
    @scans = @project.scans.recent.limit(20)
    @latest_scan = @project.latest_completed_scan
  end

  def edit; end

  def update
    if @project.update(project_params)
      redirect_to project_path(@project), notice: "Updated settings for #{@project.name}."
    else
      render :edit, status: :unprocessable_entity
    end
  end

  private

  def set_project
    @project = Project.find(params[:id])
  end

  def project_params
    params.require(:project).permit(:name, :repository_url, :webhook_url, :rescan_enabled)
  end
end
